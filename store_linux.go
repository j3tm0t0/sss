//go:build linux

package main

import "errors"

const secretStoreName = "~/.config/sss/secrets"

func loadSecret(profile string) (*Secret, error) { return fileLoadSecret(profile) }

func storeSecret(profile string, s *Secret, backend string) error {
	return fileStoreSecret(profile, s, backend)
}

func removeSecrets(profile string) error { return fileRemoveSecret(profile) }

func readMFACLI(string) (string, error) {
	return "", errors.New("-mfa-key reads the macOS keychain and is not available on Linux")
}
