package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// File backend: one JSON file per profile under ~/.config/sss/secrets, mode
// 0600. The wrapper records how the secret is protected, so reads need no
// configuration:
//
//	{"store":"file","secret":{...}}            plain JSON
//	{"store":"systemd-creds","blob":"..."}     systemd-creds ciphertext
//
// Plain files are readable by any process of the same user, which is no worse
// than the plaintext ~/.aws/credentials next to them. systemd-creds adds
// protection against a copied disk (host key, or TPM2 if present), not against
// the same user on the same host.
const (
	storeFile         = "file"
	storeSystemdCreds = "systemd-creds"
)

type secretEnvelope struct {
	Store  string  `json:"store"`
	Secret *Secret `json:"secret,omitempty"`
	Blob   string  `json:"blob,omitempty"`
}

func secretsDir() string { return filepath.Join(configDir(), "secrets") }

func secretPath(profile string) string { return filepath.Join(secretsDir(), profile+".json") }

// credsName binds a ciphertext to its profile, so one profile's blob cannot be
// swapped in for another's.
func credsName(profile string) string { return "sss-" + profile }

// runCreds is a variable so tests can stub systemd-creds.
var runCreds = func(stdin string, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("systemd-creds", args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("systemd-creds %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func readEnvelope(profile string) (*secretEnvelope, error) {
	var env secretEnvelope
	if err := loadJSON(secretPath(profile), &env); err != nil {
		return nil, err
	}
	return &env, nil
}

func fileLoadSecret(profile string) (*Secret, error) {
	env, err := readEnvelope(profile)
	if err != nil {
		return nil, fmt.Errorf("secret %s: %w", profile, err)
	}
	switch env.Store {
	case storeFile:
		if env.Secret == nil {
			return nil, fmt.Errorf("secret %s: empty", profile)
		}
		return env.Secret, nil
	case storeSystemdCreds:
		out, err := runCreds(env.Blob, "decrypt", "--user", "--name="+credsName(profile), "-", "-")
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", profile, err)
		}
		var s Secret
		if err := json.Unmarshal([]byte(out), &s); err != nil {
			return nil, fmt.Errorf("secret %s: %w", profile, err)
		}
		return &s, nil
	}
	return nil, fmt.Errorf("secret %s: unknown store %q", profile, env.Store)
}

// fileStoreSecret writes atomically (temp file + rename), so a failure leaves
// the previous value intact. An empty backend keeps the profile's current
// protection, and starts new profiles as plain files.
func fileStoreSecret(profile string, s *Secret, backend string) error {
	if backend == "" {
		backend = storeFile
		if env, err := readEnvelope(profile); err == nil && env.Store != "" {
			backend = env.Store
		}
	}
	env := secretEnvelope{Store: backend}
	switch backend {
	case storeFile:
		env.Secret = s
	case storeSystemdCreds:
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if env.Blob, err = runCreds(string(raw), "encrypt", "--user", "--name="+credsName(profile), "-", "-"); err != nil {
			return err
		}
		env.Blob = strings.TrimSpace(env.Blob)
	default:
		return fmt.Errorf("unknown store %q (use %s or %s)", backend, storeFile, storeSystemdCreds)
	}
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(secretsDir(), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(secretsDir(), "."+profile+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), secretPath(profile)); err != nil {
		return err
	}
	got, err := fileLoadSecret(profile)
	if err != nil {
		return fmt.Errorf("read back %s: %w", profile, err)
	}
	if *got != *s {
		return fmt.Errorf("read back %s: value does not match", profile)
	}
	return nil
}

func fileRemoveSecret(profile string) error {
	if err := os.Remove(secretPath(profile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
