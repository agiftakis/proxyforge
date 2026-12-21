package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	_ "embed"
)

// The active scanner's engine is ProjectDiscovery's Nuclei, pinned to one
// release and driven as a child process (Phase 6 decision D1). The app does
// NOT bundle the binary: an installer carrying a 145 MB scanner executable
// is exactly what antivirus heuristics flag. Instead, the first time the
// user opens Active Scan, the app downloads the pinned official release,
// verifies it against the checksums baked in below, and installs it openly
// under the app-data folder (the D1 provisioning amendment, 2026-12-21).
const (
	nucleiVersion          = "v3.11.1"
	nucleiTemplatesVersion = "v10.5.4"
	nucleiReleaseBase      = "https://github.com/projectdiscovery/nuclei/releases/download/" + nucleiVersion + "/"
)

// nucleiArtifact is one platform's pinned release: the zip as published on
// the release page, and the engine binary inside it. Both hashes were
// verified against the release's own nuclei_3.11.1_checksums.txt when they
// were pinned (the zip hashes match that file byte for byte; the binary
// hashes are of the files extracted from those verified zips).
type nucleiArtifact struct {
	zipName   string
	zipSHA256 string
	exeName   string
	exeSHA256 string
}

var nucleiArtifacts = map[string]nucleiArtifact{
	"windows": {
		zipName:   "nuclei_3.11.1_windows_amd64.zip",
		zipSHA256: "bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2",
		exeName:   "nuclei.exe",
		exeSHA256: "73d5e5b0dde9ea5d5fc15dcc34c756148ccae20dc431a21e611af11b8649b480",
	},
	"linux": {
		zipName:   "nuclei_3.11.1_linux_amd64.zip",
		zipSHA256: "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6",
		exeName:   "nuclei",
		exeSHA256: "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251",
	},
}

// nucleiDownloadURL is the release download for this platform. It is a
// variable so tests can point provisioning at a local server.
var nucleiDownloadURL = func() string {
	if art, ok := nucleiArtifacts[runtime.GOOS]; ok {
		return nucleiReleaseBase + art.zipName
	}
	return ""
}

// templatesZip is the curated, frozen template subset (decision D2),
// built from the nuclei-templates release by tools/curate-templates and
// embedded so the app can install it without any network access.
//
//go:embed assets/nuclei-templates.zip
var templatesZip []byte

// appDataDir is the folder everything ProxyForge keeps lives in:
// %APPDATA%\ProxyForge on Windows. openStore builds the same path for the
// traffic database.
func appDataDir() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(configDir, "ProxyForge"), nil
}

// nucleiToolsDir holds the downloaded engine: tools/nuclei under app data.
func nucleiToolsDir() (string, error) {
	base, err := appDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "tools", "nuclei"), nil
}

// nucleiExePath is where the verified engine binary lives once provisioned.
func nucleiExePath() (string, error) {
	dir, err := nucleiToolsDir()
	if err != nil {
		return "", err
	}
	art, ok := nucleiArtifacts[runtime.GOOS]
	if !ok {
		return "", fmt.Errorf("the active scanner is not available on %s", runtime.GOOS)
	}
	return filepath.Join(dir, art.exeName), nil
}

// nucleiHomeDir is the home directory the engine child process is given, so
// every file Nuclei writes (its config, its cache) stays inside
// ProxyForge's own folder instead of the user's real home.
func nucleiHomeDir() (string, error) {
	dir, err := nucleiToolsDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "home"), nil
}

// templatesDir is where the curated template subset is installed:
// nuclei-templates under app data.
func templatesDir() (string, error) {
	base, err := appDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "nuclei-templates"), nil
}

// templatesManifest is the curation manifest shipped inside the templates
// zip (proxyforge-manifest.json), written by tools/curate-templates.
type templatesManifest struct {
	TemplatesVersion string         `json:"templatesVersion"`
	Templates        int            `json:"templates"`
	Severities       map[string]int `json:"severities"`
	CredentialGated  int            `json:"credentialGatedTemplates"`
}

// hashFile returns the SHA-256 of a file, hex-encoded.
func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifyFileHash reports whether a file's SHA-256 equals want. This is the
// check that stands between a download and executing it.
func verifyFileHash(path, want string) (bool, error) {
	got, err := hashFile(path)
	if err != nil {
		return false, err
	}
	return got == want, nil
}

// engineState is the provisioning state of the Nuclei engine, as the UI
// shows it.
type engineState string

const (
	engineMissing     engineState = "missing"     // not downloaded yet, or removed (antivirus quarantine looks like this)
	engineDownloading engineState = "downloading" // the first-run download is in flight
	engineReady       engineState = "ready"       // installed and checksum-verified
	engineFailed      engineState = "failed"      // a download or verification failed; Retry is offered
)

// nucleiEngine owns the engine's provisioning: where it lives, whether the
// copy on disk is the pinned release, and the one download that installs it.
type nucleiEngine struct {
	mu       sync.Mutex
	state    engineState
	message  string
	jobDone  chan struct{} // closed when the in-flight download finishes
	hashOK   bool          // the on-disk binary matched the pin at last check
	hashPath string        // what was checked, and its size/mtime fingerprint
	hashInfo os.FileInfo
}

// engineStatus is a snapshot of the provisioning state.
type engineStatus struct {
	State   engineState
	Message string
}

// status reports the current state, checking the disk when no download is
// running: a binary that appears (provisioned another way) or disappears
// (quarantined by antivirus) is picked up on the next call. The checksum of
// a present binary is verified once per file version, not on every poll.
func (e *nucleiEngine) status() engineStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state == engineDownloading {
		return engineStatus{State: engineDownloading, Message: e.message}
	}
	exePath, err := nucleiExePath()
	if err != nil {
		return engineStatus{State: engineFailed, Message: err.Error()}
	}
	info, err := os.Stat(exePath)
	if err != nil {
		e.hashOK = false
		e.hashPath = ""
		if e.state == engineFailed {
			return engineStatus{State: engineFailed, Message: e.message}
		}
		note := versionNotePath()
		if note != "" {
			if _, nerr := os.Stat(note); nerr == nil {
				return engineStatus{State: engineMissing, Message: "Nuclei was installed here before but the file is gone — antivirus software sometimes removes scanner tools. Download it again to reinstall."}
			}
		}
		return engineStatus{State: engineMissing, Message: "Nuclei is not installed yet."}
	}
	if e.hashPath != exePath || e.hashInfo == nil || e.hashInfo.Size() != info.Size() || !e.hashInfo.ModTime().Equal(info.ModTime()) {
		art := nucleiArtifacts[runtime.GOOS]
		ok, herr := verifyFileHash(exePath, art.exeSHA256)
		if herr != nil {
			return engineStatus{State: engineFailed, Message: fmt.Sprintf("Could not check the installed Nuclei: %v.", herr)}
		}
		e.hashOK = ok
		e.hashPath = exePath
		e.hashInfo = info
	}
	if !e.hashOK {
		return engineStatus{State: engineFailed, Message: "The Nuclei file on disk is not the pinned " + nucleiVersion + " release (its checksum does not match), so ProxyForge will not run it. Download it again to replace it with the verified release."}
	}
	e.state = engineReady
	e.message = ""
	return engineStatus{State: engineReady}
}

// versionNotePath is the note installed next to the engine recording what
// was installed and how it was verified. Its survival when the binary is
// gone is how a quarantine is told apart from a fresh install.
func versionNotePath() string {
	dir, err := nucleiToolsDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "VERSION.txt")
}

// provision starts the first-run download if none is running, and returns
// the current state. The download itself runs in the background; the UI
// polls status().
func (e *nucleiEngine) provision() engineStatus {
	e.mu.Lock()
	if e.state == engineDownloading {
		st := engineStatus{State: engineDownloading, Message: e.message}
		e.mu.Unlock()
		return st
	}
	e.state = engineDownloading
	e.message = "Downloading Nuclei " + nucleiVersion + " from ProjectDiscovery's GitHub release…"
	done := make(chan struct{})
	e.jobDone = done
	e.mu.Unlock()

	go func() {
		defer close(done)
		err := downloadAndInstallNuclei(context.Background())
		e.mu.Lock()
		defer e.mu.Unlock()
		if err != nil {
			e.state = engineFailed
			e.message = err.Error()
		} else {
			e.state = engineReady
			e.message = ""
			e.hashPath = "" // force a fresh checksum of what was just installed
		}
	}()
	return engineStatus{State: engineDownloading, Message: e.message}
}

// wait blocks until any in-flight download finishes. Tests use it; the app
// polls instead.
func (e *nucleiEngine) wait() {
	e.mu.Lock()
	done := e.jobDone
	e.mu.Unlock()
	if done != nil {
		<-done
	}
}

// downloadAndInstallNuclei is the one network fetch the app ever makes for
// the active scanner, and it happens only when the user asks: download the
// pinned release zip, check the zip against the published checksum pinned
// in this build, extract the engine, check the engine against its pinned
// checksum, and only then put it in place — openly, with the Nuclei license
// and a note recording the version and both checksums beside it.
func downloadAndInstallNuclei(ctx context.Context) error {
	art, ok := nucleiArtifacts[runtime.GOOS]
	if !ok {
		return fmt.Errorf("the active scanner is not available on %s", runtime.GOOS)
	}
	url := nucleiDownloadURL()
	if url == "" {
		return fmt.Errorf("no Nuclei release is pinned for %s", runtime.GOOS)
	}
	toolsDir, err := nucleiToolsDir()
	if err != nil {
		return err
	}
	return installNuclei(ctx, url, art, toolsDir)
}

// installNuclei downloads one release zip and installs its engine into
// toolsDir, verifying both checksums in art on the way. Split out from
// downloadAndInstallNuclei so tests can provision a fake release from a
// local server.
func installNuclei(ctx context.Context, url string, art nucleiArtifact, toolsDir string) error {
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(toolsDir, "download-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	zipPath := filepath.Join(tmp, art.zipName)
	if err := downloadFile(ctx, url, zipPath); err != nil {
		return fmt.Errorf("the download failed: %w", err)
	}
	if ok, err := verifyFileHash(zipPath, art.zipSHA256); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("the downloaded release zip does not match ProjectDiscovery's published checksum for %s, so it was thrown away — nothing was installed", nucleiVersion)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	var exeTmp, licenseTmp string
	for _, f := range zr.File {
		switch f.Name {
		case art.exeName:
			exeTmp = filepath.Join(tmp, art.exeName)
			if err := extractZipFile(f, exeTmp, 0o755); err != nil {
				return err
			}
		case "LICENSE.md":
			licenseTmp = filepath.Join(tmp, "LICENSE.md")
			if err := extractZipFile(f, licenseTmp, 0o644); err != nil {
				return err
			}
		}
	}
	if exeTmp == "" {
		return fmt.Errorf("the release zip did not contain %s", art.exeName)
	}
	if ok, err := verifyFileHash(exeTmp, art.exeSHA256); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("the Nuclei binary in the release does not match its pinned checksum, so it was thrown away — nothing was installed")
	}

	exePath := filepath.Join(toolsDir, art.exeName)
	if err := os.Rename(exeTmp, exePath); err != nil {
		// Across filesystems a rename fails; the temp dir is inside the
		// tools dir, so this is only a fallback.
		if err := copyFile(exeTmp, exePath, 0o755); err != nil {
			return err
		}
	}
	if licenseTmp != "" {
		_ = copyFile(licenseTmp, filepath.Join(toolsDir, "LICENSE.md"), 0o644)
	}
	note := fmt.Sprintf("Nuclei %s (ProjectDiscovery, MIT License — see LICENSE.md)\nDownloaded from %s\nRelease zip SHA-256: %s\nBinary SHA-256: %s (verified before install)\n",
		nucleiVersion, url, art.zipSHA256, art.exeSHA256)
	if err := os.WriteFile(filepath.Join(toolsDir, "VERSION.txt"), []byte(note), 0o644); err != nil {
		return err
	}
	return nil
}

// downloadFile fetches url to path. It deliberately uses a plain client:
// the scan engine must never be fetched through ProxyForge's own proxy.
func downloadFile(ctx context.Context, url, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the release server answered %s", resp.Status)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}

func extractZipFile(f *zip.File, dest string, mode os.FileMode) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, rc)
	return err
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// ensureTemplates installs the embedded curated template subset into the
// app-data folder if it is not already there at the pinned version, and
// returns its manifest. Templates are never downloaded at runtime
// (decision D6): what ships is what runs.
func ensureTemplates() (*templatesManifest, error) {
	dir, err := templatesDir()
	if err != nil {
		return nil, err
	}
	if m, err := readTemplatesManifest(dir); err == nil && m.TemplatesVersion == nucleiTemplatesVersion {
		return m, nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(templatesZip), int64(len(templatesZip)))
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		// Zip-slip guard: every entry must stay inside the templates dir.
		name := filepath.Clean(f.Name)
		if name == "." || strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
			return nil, fmt.Errorf("the embedded templates contain an unsafe path %q", f.Name)
		}
		dest := filepath.Join(dir, name)
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return nil, err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		if err := extractZipFile(f, dest, 0o644); err != nil {
			return nil, err
		}
	}
	return readTemplatesManifest(dir)
}

func readTemplatesManifest(dir string) (*templatesManifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, "proxyforge-manifest.json"))
	if err != nil {
		return nil, err
	}
	var m templatesManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// nucleiChildEnv builds the environment for the engine process: its home
// (and, on Windows, its profile and app-data roots) point inside
// ProxyForge's folder, so Nuclei's config and cache stay ours; and every
// proxy variable is scrubbed, so scan traffic always goes directly to the
// target — never through ProxyForge itself, and never through a proxy the
// user's shell happened to set.
func nucleiChildEnv() ([]string, error) {
	home, err := nucleiHomeDir()
	if err != nil {
		return nil, err
	}
	for _, sub := range []string{"", filepath.Join("AppData", "Roaming"), filepath.Join("AppData", "Local"), ".config", ".cache"} {
		if err := os.MkdirAll(filepath.Join(home, sub), 0o755); err != nil {
			return nil, err
		}
	}
	overrides := map[string]string{
		"HOME":         home,
		"USERPROFILE":  home,
		"APPDATA":      filepath.Join(home, "AppData", "Roaming"),
		"LOCALAPPDATA": filepath.Join(home, "AppData", "Local"),
	}
	scrubbed := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	}
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if scrubbed[name] {
			continue
		}
		if _, replaced := overrides[name]; replaced {
			continue
		}
		env = append(env, kv)
	}
	for name, value := range overrides {
		env = append(env, name+"="+value)
	}
	return env, nil
}
