package main

import (
	"os"
	"strings"
	"testing"
)

func TestFileSecretRoundTrip(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := &Secret{AccessKeyID: "AKIA", SecretAccessKey: "sk", MFASerial: "arn:x", TOTPSecret: "GEZDGNBV"}
	if err := fileStoreSecret("p", s, ""); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(secretPath("p"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", fi, err)
	}
	got, err := fileLoadSecret("p")
	if err != nil || *got != *s {
		t.Fatalf("got %v, %v", got, err)
	}
	if err := fileRemoveSecret("p"); err != nil {
		t.Fatal(err)
	}
	if err := fileRemoveSecret("p"); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
	if _, err := fileLoadSecret("p"); err == nil {
		t.Fatal("expected error after remove")
	}
}

func TestSystemdCredsKeepsStoreAndBindsName(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var names []string
	old := runCreds
	defer func() { runCreds = old }()
	runCreds = func(stdin string, args ...string) (string, error) {
		names = append(names, args[0]+" "+args[2])
		if args[0] == "encrypt" {
			return "ENC:" + stdin + "\n", nil
		}
		return strings.TrimPrefix(stdin, "ENC:"), nil
	}
	s := &Secret{AccessKeyID: "AKIA", SecretAccessKey: "sk", MFASerial: "arn:x", TOTPSecret: "GEZDGNBV"}
	if err := fileStoreSecret("p", s, storeSystemdCreds); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(secretPath("p"))
	if strings.Contains(string(b), "sk") && strings.Contains(string(b), `"secret"`) {
		t.Errorf("plaintext secret written: %s", b)
	}
	// Re-init without -store keeps the profile's protection.
	if err := fileStoreSecret("p", s, ""); err != nil {
		t.Fatal(err)
	}
	if env, _ := readEnvelope("p"); env.Store != storeSystemdCreds {
		t.Errorf("store changed to %q", env.Store)
	}
	for _, n := range names {
		if !strings.HasSuffix(n, "--name=sss-p") {
			t.Errorf("call %q lacks the profile-bound name", n)
		}
	}
	if err := fileStoreSecret("p", s, "bogus"); err == nil {
		t.Error("unknown store accepted")
	}
}
