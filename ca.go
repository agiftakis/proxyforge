package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// loadOrCreateCA returns this install's certificate authority and the path to
// its certificate, generating a new unique CA on first run.
func loadOrCreateCA() (*tls.Certificate, string, error) {
	// %APPDATA% on Windows.
	configDir, err := os.UserConfigDir()
	if err != nil {
		return nil, "", err
	}
	dir := filepath.Join(configDir, "ProxyForge")
	certPath := filepath.Join(dir, "ca-cert.pem")
	keyPath := filepath.Join(dir, "ca-key.pem")

	certExists, err := fileExists(certPath)
	if err != nil {
		return nil, "", err
	}
	keyExists, err := fileExists(keyPath)
	if err != nil {
		return nil, "", err
	}

	// Never silently replace half a CA: the user may already trust the certificate.
	if certExists != keyExists {
		return nil, "", fmt.Errorf("incomplete CA in %s: need both ca-cert.pem and ca-key.pem (remove the leftover file to generate a new CA)", dir)
	}
	if !certExists {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, "", err
		}
		if err := createCA(certPath, keyPath); err != nil {
			return nil, "", fmt.Errorf("generate CA: %w", err)
		}
	}

	ca, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, "", fmt.Errorf("load CA from %s: %w", dir, err)
	}
	return &ca, certPath, nil
}

func createCA(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	now := time.Now()
	// CreateCertificate picks a random serial number when none is given.
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "ProxyForge CA", Organization: []string{"ProxyForge"}},
		NotBefore:             now.Add(-time.Hour), // tolerate small clock differences
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true, // may sign leaf certificates only
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}

	keyFile, err := createPrivateFile(keyPath)
	if err != nil {
		return err
	}
	if err := writePEM(keyFile, "PRIVATE KEY", keyDER); err != nil {
		return errors.Join(err, os.Remove(keyPath))
	}

	certFile, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return errors.Join(err, os.Remove(keyPath))
	}
	if err := writePEM(certFile, "CERTIFICATE", certDER); err != nil {
		return errors.Join(err, os.Remove(certPath), os.Remove(keyPath))
	}
	return nil
}

// writePEM writes a single PEM block to f and closes it.
func writePEM(f *os.File, blockType string, der []byte) error {
	err := pem.Encode(f, &pem.Block{Type: blockType, Bytes: der})
	return errors.Join(err, f.Close())
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
