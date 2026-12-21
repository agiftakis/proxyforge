// Command curate-templates builds the active scanner's frozen template
// subset from a nuclei-templates release tree.
//
// It is a build-time tool only: it is never part of the app. It reads an
// extracted projectdiscovery/nuclei-templates release (the directory that
// contains http/, helpers/ and .nuclei-ignore), keeps the HTTP templates
// ProxyForge's active scanner may run, and writes them — plus the helpers/
// payload files some templates reference, the templates license and the
// release's .nuclei-ignore — into a single zip the app embeds.
//
// Excluded, per the Phase 6 decision sheet (D2):
//   - any template with a non-HTTP protocol block (dns, network, tcp, code,
//     javascript, headless, file, ssl, websocket, whois) or a workflows block;
//   - any template tagged dos, intrusive, fuzz or token-spray;
//   - any template that does not parse.
//
// Default-login templates are KEPT: they are gated at scan time, not here.
//
// Usage:
//
//	go run ./tools/curate-templates -src <release dir> -out assets/nuclei-templates.zip [-version v10.5.4]
package main

import (
	"archive/zip"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// excludedTags are the tags a desktop v1 may never fire (decision D2).
var excludedTags = []string{"dos", "intrusive", "fuzz", "token-spray"}

// nonHTTPKeys are top-level template keys that make a template something
// other than a plain HTTP template.
var nonHTTPKeys = []string{
	"dns", "network", "tcp", "code", "javascript", "headless", "file", "ssl",
	"websocket", "whois", "workflows",
}

// credentialTags mark the credential-guessing templates kept in the subset
// but gated behind the scan-time opt-in.
var credentialTags = []string{"default-login", "default-logins", "creds-stuffing"}

type manifest struct {
	TemplatesVersion   string         `json:"templatesVersion"`
	Source             string         `json:"source"`
	License            string         `json:"license"`
	Templates          int            `json:"templates"`
	Severities         map[string]int `json:"severities"`
	CredentialGated    int            `json:"credentialGatedTemplates"`
	ExcludedByTag      int            `json:"excludedByTag"`
	ExcludedByProtocol int            `json:"excludedByProtocol"`
	ExcludedUnparsable int            `json:"excludedUnparsable"`
	CuratedAt          string         `json:"curatedAt"`
}

// templateHead is the part of a template curation reads: its info block and
// which top-level keys it carries.
type templateHead struct {
	Info struct {
		Severity string   `yaml:"severity"`
		Tags     flexTags `yaml:"tags"`
	} `yaml:"info"`
}

// flexTags accepts tags written as one comma-separated string or as a list.
type flexTags []string

func (f *flexTags) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		for _, t := range strings.Split(value.Value, ",") {
			if t = strings.TrimSpace(t); t != "" {
				*f = append(*f, t)
			}
		}
		return nil
	}
	var list []string
	if err := value.Decode(&list); err != nil {
		return err
	}
	*f = list
	return nil
}

func main() {
	src := flag.String("src", "", "extracted nuclei-templates release directory")
	out := flag.String("out", "", "zip file to write")
	version := flag.String("version", "v10.5.4", "templates release version")
	flag.Parse()
	if *src == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: curate-templates -src <release dir> -out <zip> [-version vX.Y.Z]")
		os.Exit(2)
	}
	if err := run(*src, *out, *version); err != nil {
		fmt.Fprintln(os.Stderr, "curate-templates:", err)
		os.Exit(1)
	}
}

func run(src, out, version string) error {
	httpRoot := filepath.Join(src, "http")
	if st, err := os.Stat(httpRoot); err != nil || !st.IsDir() {
		return fmt.Errorf("%s does not look like a nuclei-templates release (no http/ directory)", src)
	}

	m := manifest{
		TemplatesVersion: version,
		Source:           "github.com/projectdiscovery/nuclei-templates",
		License:          "MIT",
		Severities:       map[string]int{},
		CuratedAt:        time.Now().UTC().Format("2006-01-02"),
	}
	excluded := map[string]bool{}
	for _, t := range excludedTags {
		excluded[t] = true
	}
	credential := map[string]bool{}
	for _, t := range credentialTags {
		credential[t] = true
	}

	// Collect the kept template files first, in sorted order, so the zip is
	// built deterministically.
	var kept []string
	err := filepath.WalkDir(httpRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !isYAML(path) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Which top-level keys does the template carry?
		var keys map[string]any
		if err := yaml.Unmarshal(data, &keys); err != nil {
			m.ExcludedUnparsable++
			return nil
		}
		for _, k := range nonHTTPKeys {
			if _, ok := keys[k]; ok {
				m.ExcludedByProtocol++
				return nil
			}
		}
		var head templateHead
		if err := yaml.Unmarshal(data, &head); err != nil {
			m.ExcludedUnparsable++
			return nil
		}
		gated := false
		for _, t := range head.Info.Tags {
			if excluded[t] {
				m.ExcludedByTag++
				return nil
			}
			if credential[t] {
				gated = true
			}
		}
		if gated {
			m.CredentialGated++
		}
		sev := strings.ToLower(strings.TrimSpace(head.Info.Severity))
		if sev == "" {
			sev = "unknown"
		}
		m.Severities[sev]++
		m.Templates++
		kept = append(kept, path)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(kept)

	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	// A fixed entry time keeps rebuilds of the same release byte-identical.
	entryTime := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	add := func(name string, data []byte) error {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		hdr.SetModTime(entryTime)
		// Templates are data, not executables: no exec bit, owner read/write.
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}

	for _, path := range kept {
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := add(filepath.ToSlash(rel), data); err != nil {
			return err
		}
	}

	// helpers/ carries the wordlists and payload files templates reference.
	helpersRoot := filepath.Join(src, "helpers")
	if st, err := os.Stat(helpersRoot); err == nil && st.IsDir() {
		var helpers []string
		err := filepath.WalkDir(helpersRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				helpers = append(helpers, path)
			}
			return nil
		})
		if err != nil {
			return err
		}
		sort.Strings(helpers)
		for _, path := range helpers {
			rel, err := filepath.Rel(src, path)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if err := add(filepath.ToSlash(rel), data); err != nil {
				return err
			}
		}
	}

	for _, extra := range []struct{ src, name string }{
		{filepath.Join(src, ".nuclei-ignore"), ".nuclei-ignore"},
		{filepath.Join(src, "LICENSE.md"), "LICENSE.md"},
	} {
		data, err := os.ReadFile(extra.src)
		if err != nil {
			return fmt.Errorf("release is missing %s: %w", extra.name, err)
		}
		if err := add(extra.name, data); err != nil {
			return err
		}
	}

	manifestJSON, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := add("proxyforge-manifest.json", manifestJSON); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	fmt.Printf("kept %d templates (severities %v)\n", m.Templates, m.Severities)
	fmt.Printf("credential-gated (kept, opt-in at scan time): %d\n", m.CredentialGated)
	fmt.Printf("excluded: %d by tag %v, %d by protocol, %d unparsable\n",
		m.ExcludedByTag, excludedTags, m.ExcludedByProtocol, m.ExcludedUnparsable)
	return nil
}

func isYAML(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}
