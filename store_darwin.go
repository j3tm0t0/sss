//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	securityBin     = "/usr/bin/security"
	keychainService = "sss"
	// A keychain dialog nobody answers (e.g. under launchd) must not hang forever.
	securityTimeout = 2 * time.Minute
)

func runSecurity(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), securityTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, securityBin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", fmt.Errorf("timed out after %s (a keychain dialog may be waiting)", securityTimeout)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String() + " " + stdout.String())
		if strings.Contains(msg, "User interaction is not allowed") {
			msg += " (keychain is locked: run from the GUI session, e.g. the launchd agent)"
		}
		return "", fmt.Errorf("%s", msg)
	}
	return stdout.String(), nil
}

// loginKeychain pins every lookup and write to the login keychain, so a
// changed default keychain or a duplicate item elsewhere is never used.
func loginKeychain() (string, error) {
	out, err := runSecurity("", "login-keychain")
	if err != nil {
		return "", fmt.Errorf("security login-keychain: %w", err)
	}
	return strings.Trim(strings.TrimSpace(out), `"`), nil
}

func readKeychain(service, account string) (string, error) {
	kc, err := loginKeychain()
	if err != nil {
		return "", err
	}
	out, err := runSecurity("", "find-generic-password", "-s", service, "-a", account, "-w", kc)
	if err != nil {
		return "", fmt.Errorf("keychain %s/%s: %w", service, account, err)
	}
	return strings.TrimRight(out, "\n"), nil
}

func loadSecret(account string) (*Secret, error) {
	v, err := readKeychain(keychainService, account)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("keychain %s/%s: %w", keychainService, account, err)
	}
	var s Secret
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("keychain %s/%s: %w", keychainService, account, err)
	}
	return &s, nil
}

// addSecret writes through `security -i` so the secret never appears in argv,
// then reads it back. The value is base64 so it needs no quoting.
func addSecret(kc, account string, s *Secret) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	line := fmt.Sprintf("add-generic-password -s %s -a \"%s\" -l \"sss: %s\" -T %s -w %s \"%s\"\n",
		keychainService, account, account, securityBin, base64.StdEncoding.EncodeToString(raw), kc)
	if _, err := runSecurity(line, "-i"); err != nil {
		return fmt.Errorf("add %s: %w", account, err)
	}
	got, err := loadSecret(account)
	if err != nil {
		return fmt.Errorf("read back %s: %w", account, err)
	}
	if *got != *s {
		return fmt.Errorf("read back %s: value does not match", account)
	}
	return nil
}

func deleteSecret(kc, account string) error {
	_, err := runSecurity("", "delete-generic-password", "-s", keychainService, "-a", account, kc)
	if err != nil && strings.Contains(err.Error(), "could not be found") {
		return nil
	}
	return err
}

// storeSecret never leaves the profile without a readable copy: the new value
// is first written and verified under a temporary account, which also proves
// the keychain is writable, and only then replaces the real item. -U is not
// used because changing an existing item's ACL can block on a dialog.
func storeSecret(profile string, s *Secret, _ string) error {
	kc, err := loginKeychain()
	if err != nil {
		return err
	}
	tmp := profile + ".new"
	if err := deleteSecret(kc, tmp); err != nil {
		return err
	}
	if err := addSecret(kc, tmp, s); err != nil {
		return err
	}
	if err := deleteSecret(kc, profile); err != nil {
		return fmt.Errorf("%w (new value kept in keychain item %s/%s)", err, keychainService, tmp)
	}
	if err := addSecret(kc, profile, s); err != nil {
		return fmt.Errorf("%w (new value kept in keychain item %s/%s; rerun sss init %s)", err, keychainService, tmp, profile)
	}
	return deleteSecret(kc, tmp)
}

// removeSecrets deletes a profile's keychain items, including a leftover
// temporary one from an interrupted init.
func removeSecrets(profile string) error {
	kc, err := loginKeychain()
	if err != nil {
		return err
	}
	for _, account := range []string{profile, profile + ".new"} {
		if err := deleteSecret(kc, account); err != nil {
			return fmt.Errorf("keychain %s/%s: %w", keychainService, account, err)
		}
	}
	return nil
}

// readMFACLI reads a TOTP seed stored by `mfa set <key>`.
func readMFACLI(key string) (string, error) { return readKeychain("mfa.cli", key) }

const secretStoreName = "keychain"
