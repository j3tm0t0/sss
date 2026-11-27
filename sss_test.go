package main

import (
	"encoding/base32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 Appendix B, SHA-1 seed, truncated to 6 digits.
	key := []byte("12345678901234567890")
	for ts, want := range map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	} {
		if got := totp(key, time.Unix(ts, 0)); got != want {
			t.Errorf("totp(%d) = %s, want %s", ts, got, want)
		}
	}
}

func TestDecodeTOTPSecretLenient(t *testing.T) {
	want := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for _, in := range []string{want, "gezd gnbv gy3t qojq gezd gnbv gy3t qojq", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"} {
		key, err := decodeTOTPSecret(in)
		if err != nil || string(key) != "12345678901234567890" {
			t.Errorf("decode(%q) = %q, %v", in, key, err)
		}
	}
	if _, err := decodeTOTPSecret("GEZDGNB"); err != nil {
		t.Errorf("unpadded secret rejected: %v", err)
	}
}

const credSample = `[default]
aws_access_key_id     = AKIA_DEFAULT
aws_secret_access_key = s0

[target]
# aws_access_key_id = commented
aws_access_key_id     = OLD
aws_secret_access_key = OLDSECRET
aws_session_token     = OLDTOKEN
mfa_serial            = arn:aws:iam::1:mfa/x

[other]
source_profile = target
`

func TestUpdateSectionKeepsEverythingElse(t *testing.T) {
	got := updateSection(credSample, "target", [][2]string{
		{"aws_access_key_id", "NEW"},
		{"aws_secret_access_key", "NEWSECRET"},
		{"aws_session_token", "NEWTOKEN"},
	})
	want := `[default]
aws_access_key_id     = AKIA_DEFAULT
aws_secret_access_key = s0

[target]
# aws_access_key_id = commented
aws_access_key_id     = NEW
aws_secret_access_key = NEWSECRET
aws_session_token     = NEWTOKEN
mfa_serial            = arn:aws:iam::1:mfa/x

[other]
source_profile = target
`
	if got != want {
		t.Errorf("got:\n%s", got)
	}
	if v := readCredValue(got, "target", "aws_access_key_id"); v != "NEW" {
		t.Errorf("readCredValue = %q", v)
	}
}

func TestUpdateSectionInsertsMissingKeys(t *testing.T) {
	got := updateSection("[a]\nx = 1\n\n[b]\ny = 2\n", "a", [][2]string{{"aws_session_token", "T"}})
	if want := "[a]\nx = 1\naws_session_token = T\n\n[b]\ny = 2\n"; got != want {
		t.Errorf("got %q", got)
	}
	got = updateSection("[b]\ny = 2", "a", [][2]string{{"k", "v"}})
	if want := "[b]\ny = 2\n\n[a]\nk = v\n"; got != want {
		t.Errorf("got %q", got)
	}
}

func TestNeedsRefresh(t *testing.T) {
	content := "[p]\naws_access_key_id = ASIA1\naws_secret_access_key = S\naws_session_token = TOKEN\n"
	st := ProfileState{AccessKeyID: "ASIA1", TokenSHA256: tokenSHA256("TOKEN"), Expiration: time.Now().Add(10 * time.Hour)}
	if need, why := needsRefresh(st, true, content, "p", 2*time.Hour); need {
		t.Errorf("valid token should not need refresh: %s", why)
	}
	for name, c := range map[string]string{
		"other key id":   strings.Replace(content, "ASIA1", "OTHER", 1),
		"other token":    strings.Replace(content, "TOKEN", "STALE", 1),
		"missing token":  strings.Replace(content, "aws_session_token = TOKEN\n", "", 1),
		"missing secret": strings.Replace(content, "aws_secret_access_key = S\n", "", 1),
	} {
		if need, _ := needsRefresh(st, true, c, "p", 2*time.Hour); !need {
			t.Errorf("%s: should need refresh", name)
		}
	}
	old := st
	old.TokenSHA256 = ""
	if need, _ := needsRefresh(old, true, content, "p", 2*time.Hour); need {
		t.Error("state without token hash should still be accepted")
	}
	st.Expiration = time.Now().Add(time.Hour)
	if need, _ := needsRefresh(st, true, content, "p", 2*time.Hour); !need {
		t.Error("expiring token should need refresh")
	}
}

func TestValidateProfileName(t *testing.T) {
	for _, ok := range []string{"example-org-mfa", "a.b_c@d"} {
		if err := validateProfileName(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a]b", "[a", "a b", "a\nb", "a\"b", "a\\b", "a#b"} {
		if validateProfileName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(link, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("symlink was replaced")
	}
	if b, _ := os.ReadFile(real); string(b) != "new" {
		t.Errorf("content = %q", b)
	}
	if fi, _ := os.Stat(real); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
	}

	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "missing"), dangling); err != nil {
		t.Fatal(err)
	}
	if writeFileAtomic(dangling, []byte("x")) == nil {
		t.Error("dangling symlink should be an error")
	}
}

func TestLoadStateFormats(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// First version: profile map at the top level.
	os.WriteFile(statePath(), []byte(`{"p":{"access_key_id":"ASIA1","expiration":"2030-01-01T00:00:00Z"}}`), 0o600)
	if st := loadState(); st.Profiles["p"].AccessKeyID != "ASIA1" {
		t.Errorf("old format not loaded: %+v", st)
	}
	os.WriteFile(statePath(), []byte(`{"profiles":{"p":{"access_key_id":"ASIA2"}},"totp_steps":{"arn:x":5}}`), 0o600)
	if st := loadState(); st.Profiles["p"].AccessKeyID != "ASIA2" || st.TOTPSteps["arn:x"] != 5 {
		t.Errorf("new format not loaded: %+v", st)
	}
	os.WriteFile(statePath(), []byte(`{broken`), 0o600)
	if st := loadState(); len(st.Profiles) != 0 || st.TOTPSteps == nil {
		t.Errorf("corrupt state should load as empty: %+v", st)
	}
	if _, err := os.Stat(statePath() + ".corrupt"); err != nil {
		t.Error("corrupt state was not kept aside")
	}
}

func TestFreshTOTPSkipsUsedStep(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	_, step, err := freshTOTP(secret, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, s2, _ := freshTOTP(secret, step-1); s2 < step {
		t.Errorf("step went backwards: %d < %d", s2, step)
	}
	// A lastStep far in the future (clock set back) must not block.
	start := time.Now()
	freshTOTP(secret, step+100)
	if time.Since(start) > 6*time.Second {
		t.Error("blocked on a far-future lastStep")
	}
}

func TestStableBrewPath(t *testing.T) {
	prefix := t.TempDir()
	cellar := filepath.Join(prefix, "Cellar", "sss", "0.1.0", "bin")
	if err := os.MkdirAll(cellar, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(cellar, "sss")
	if err := os.WriteFile(exe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	// t.TempDir may itself sit behind a symlink (/var -> /private/var).
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	prefix, _, _ = strings.Cut(exe, "/Cellar/")
	if err := os.MkdirAll(filepath.Join(prefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(prefix, "bin", "sss")
	if got := stableBrewPath(exe); got != exe {
		t.Errorf("no symlink: got %s, want %s", got, exe)
	}
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	if got := stableBrewPath(exe); got != link {
		t.Errorf("got %s, want %s", got, link)
	}
	if got := stableBrewPath("/usr/local/bin/sss"); got != "/usr/local/bin/sss" {
		t.Errorf("non-brew path changed: %s", got)
	}
}
