// sss (STS Session Sustainer) keeps MFA-authenticated STS session tokens in
// ~/.aws/credentials fresh, reading long-term keys and TOTP seeds from the
// macOS keychain. Run it from a LaunchAgent so it works while SSH sessions
// cannot unlock the keychain.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type Profile struct {
	Name     string `json:"name"`
	Duration int32  `json:"duration,omitempty"`
}

type Config struct {
	CredentialsFile string    `json:"credentials_file,omitempty"`
	RefreshBefore   string    `json:"refresh_before,omitempty"`
	Profiles        []Profile `json:"profiles"`
}

type ProfileState struct {
	AccessKeyID string    `json:"access_key_id"`
	TokenSHA256 string    `json:"token_sha256,omitempty"`
	Expiration  time.Time `json:"expiration"`
	Failures    int       `json:"failures,omitempty"` // consecutive failed refreshes
}

type State struct {
	Profiles  map[string]ProfileState `json:"profiles"`
	TOTPSteps map[string]int64        `json:"totp_steps,omitempty"` // last used step per MFA serial
}

const (
	defaultDuration      = 129600 // the maximum for GetSessionToken with an IAM user
	defaultRefreshBefore = 2 * time.Hour
	// Failures right after wake (network not up yet) are common; stay quiet
	// until they repeat or the token is about to run out.
	notifyAfterFailures = 3
)

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		panic(err)
	}
	return h
}

func configDir() string { return filepath.Join(homeDir(), ".config", "sss") }

func loadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func saveJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'))
}

func loadConfig() (*Config, error) {
	var c Config
	if err := loadJSON(filepath.Join(configDir(), "config.json"), &c); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if c.CredentialsFile == "" {
		c.CredentialsFile = filepath.Join(homeDir(), ".aws", "credentials")
	} else if rest, ok := strings.CutPrefix(c.CredentialsFile, "~/"); ok {
		c.CredentialsFile = filepath.Join(homeDir(), rest)
	}
	for _, p := range c.Profiles {
		if err := validateProfileName(p.Name); err != nil {
			return nil, fmt.Errorf("config.json: %w", err)
		}
	}
	return &c, nil
}

func (c *Config) refreshBefore() (time.Duration, error) {
	if c.RefreshBefore == "" {
		return defaultRefreshBefore, nil
	}
	return time.ParseDuration(c.RefreshBefore)
}

func statePath() string { return filepath.Join(configDir(), "state.json") }

// loadState never fails on a broken file: state holds no secrets, and an empty
// state just makes every profile refresh once.
func loadState() *State {
	s := &State{}
	b, err := os.ReadFile(statePath())
	if err == nil {
		if err = json.Unmarshal(b, s); err == nil && s.Profiles == nil {
			// The first version stored the profile map at the top level.
			err = json.Unmarshal(b, &s.Profiles)
		}
	}
	if err != nil && !os.IsNotExist(err) {
		logf("WARNING: ignoring unreadable %s: %v", statePath(), err)
		_ = os.Rename(statePath(), statePath()+".corrupt")
		s = &State{}
	}
	if s.Profiles == nil {
		s.Profiles = map[string]ProfileState{}
	}
	if s.TOTPSteps == nil {
		s.TOTPSteps = map[string]int64{}
	}
	return s
}

var profileNameRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]+$`)

// validateProfileName keeps names safe for the INI section header and the
// keychain command line.
func validateProfileName(name string) error {
	if !profileNameRe.MatchString(name) {
		return fmt.Errorf("invalid profile name %q (allowed: letters, digits and . _ @ + -)", name)
	}
	return nil
}

// lockState serializes runs (launchd vs. a manual refresh or init) so their
// read-modify-write of credentials and state cannot lose each other's updates.
func lockState() (release func(), err error) {
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(configDir(), "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func tokenSHA256(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func logf(format string, args ...any) {
	fmt.Printf("%s "+format+"\n", append([]any{time.Now().Format(time.RFC3339)}, args...)...)
}

func notify(msg string) {
	script := fmt.Sprintf("display notification %q with title \"sss\"", msg)
	_ = exec.Command("/usr/bin/osascript", "-e", script).Run()
}

// needsRefresh also checks the credentials file, because another tool
// (or a Dropbox conflict) may have replaced the token we issued.
func needsRefresh(st ProfileState, ok bool, credContent, profile string, before time.Duration) (bool, string) {
	if !ok {
		return true, "no state"
	}
	if cur := readCredValue(credContent, profile, "aws_access_key_id"); cur != st.AccessKeyID {
		return true, "credentials file changed"
	}
	if readCredValue(credContent, profile, "aws_secret_access_key") == "" {
		return true, "credentials file changed"
	}
	// State written before token_sha256 existed has no hash; skip until the next refresh.
	if st.TokenSHA256 != "" && tokenSHA256(readCredValue(credContent, profile, "aws_session_token")) != st.TokenSHA256 {
		return true, "credentials file changed"
	}
	if left := time.Until(st.Expiration); left < before {
		return true, fmt.Sprintf("expires in %s", left.Round(time.Minute))
	}
	return false, ""
}

func getSessionToken(state *State, sec *Secret, duration int32) (*sts.GetSessionTokenOutput, error) {
	code, step, err := freshTOTP(sec.TOTPSecret, state.TOTPSteps[sec.MFASerial])
	if err != nil {
		return nil, err
	}
	// Recorded even if the call fails: a code AWS has seen may count as used.
	state.TOTPSteps[sec.MFASerial] = step
	// The timeout starts after the TOTP wait, which can take up to ~35s.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := sts.New(sts.Options{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider(sec.AccessKeyID, sec.SecretAccessKey, ""),
	})
	return client.GetSessionToken(ctx, &sts.GetSessionTokenInput{
		DurationSeconds: aws.Int32(duration),
		SerialNumber:    aws.String(sec.MFASerial),
		TokenCode:       aws.String(code),
	})
}

func cmdRefresh(args []string) error {
	fs := flag.NewFlagSet("refresh", flag.ExitOnError)
	force := fs.Bool("f", false, "refresh even if the current token is still valid")
	notifyOnErr := fs.Bool("notify", false, "show a macOS notification on failure")
	fs.Parse(args)

	urgent, err := runRefresh(fs.Args(), *force)
	if err != nil && *notifyOnErr && urgent {
		notify("STS refresh failed: " + err.Error())
	}
	return err
}

// runRefresh reports urgent=true when a failure deserves a notification:
// setup errors, repeated failures, or a token close to (or past) expiry.
func runRefresh(names []string, force bool) (urgent bool, err error) {
	release, err := lockState()
	if err != nil {
		return true, err
	}
	defer release()
	cfg, err := loadConfig()
	if err != nil {
		return true, err
	}
	before, err := cfg.refreshBefore()
	if err != nil {
		return true, fmt.Errorf("refresh_before: %w", err)
	}
	targets := cfg.Profiles
	if len(names) > 0 {
		targets = nil
		for _, name := range names {
			i := slices.IndexFunc(cfg.Profiles, func(p Profile) bool { return p.Name == name })
			if i < 0 {
				return true, fmt.Errorf("profile %q is not configured (run sss init)", name)
			}
			targets = append(targets, cfg.Profiles[i])
		}
	}
	if len(targets) == 0 {
		return true, errors.New("no profiles configured (run sss init)")
	}
	state := loadState()

	var failed []string
	for _, p := range targets {
		err := refreshProfile(cfg, state, p, force, before)
		st := state.Profiles[p.Name]
		if err == nil {
			st.Failures = 0
		} else {
			logf("%s: ERROR %v", p.Name, err)
			failed = append(failed, p.Name)
			st.Failures++
			if st.Failures >= notifyAfterFailures || time.Until(st.Expiration) < before/2 {
				urgent = true
			}
		}
		state.Profiles[p.Name] = st
	}
	if err := saveJSON(statePath(), state); err != nil {
		return true, err
	}
	if len(failed) > 0 {
		return urgent, fmt.Errorf("failed: %s", strings.Join(failed, ", "))
	}
	return false, nil
}

func refreshProfile(cfg *Config, state *State, p Profile, force bool, before time.Duration) error {
	content, err := os.ReadFile(cfg.CredentialsFile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	st, ok := state.Profiles[p.Name]
	need, reason := needsRefresh(st, ok && !st.Expiration.IsZero(), string(content), p.Name, before)
	if !need && !force {
		return nil
	}
	if force {
		reason = "forced"
	}

	sec, err := loadSecret(p.Name)
	if err != nil {
		return err
	}
	duration := p.Duration
	if duration == 0 {
		duration = defaultDuration
	}
	out, err := getSessionToken(state, sec, duration)
	if err != nil {
		return err
	}
	c := out.Credentials

	// Re-read: another tool may have edited the file during the STS call.
	content, err = os.ReadFile(cfg.CredentialsFile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	updated := updateSection(string(content), p.Name, [][2]string{
		{"aws_access_key_id", *c.AccessKeyId},
		{"aws_secret_access_key", *c.SecretAccessKey},
		{"aws_session_token", *c.SessionToken},
	})
	if err := writeFileAtomic(cfg.CredentialsFile, []byte(updated)); err != nil {
		return err
	}
	state.Profiles[p.Name] = ProfileState{AccessKeyID: *c.AccessKeyId, TokenSHA256: tokenSHA256(*c.SessionToken), Expiration: *c.Expiration}
	logf("%s: refreshed (%s), expires %s", p.Name, reason, c.Expiration.Local().Format(time.RFC3339))
	return nil
}

func cmdStatus() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	state := loadState()
	content, _ := os.ReadFile(cfg.CredentialsFile)
	before, err := cfg.refreshBefore()
	if err != nil {
		return err
	}
	for _, p := range cfg.Profiles {
		st, ok := state.Profiles[p.Name]
		ok = ok && !st.Expiration.IsZero()
		need, reason := needsRefresh(st, ok, string(content), p.Name, before)
		if st.Failures > 0 {
			reason += fmt.Sprintf(", %d consecutive failures", st.Failures)
		}
		switch {
		case !ok:
			fmt.Printf("%-24s never refreshed\n", p.Name)
		case need:
			fmt.Printf("%-24s expires %s (refresh due: %s)\n", p.Name, st.Expiration.Local().Format(time.DateTime), reason)
		default:
			fmt.Printf("%-24s expires %s (in %s)\n", p.Name, st.Expiration.Local().Format(time.DateTime), time.Until(st.Expiration).Round(time.Minute))
		}
	}
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	rc := fs.String("rc", "", "import access key, secret and MFA serial from this sesstok rc file")
	mfaKey := fs.String("mfa-key", "", "import the TOTP seed stored by 'mfa set <key>' (keychain service mfa.cli)")
	accessKeyID := fs.String("access-key-id", "", "IAM access key ID")
	mfaSerial := fs.String("mfa-serial", "", "MFA device ARN")
	duration := fs.Int("duration", 0, "session duration in seconds (default 129600)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), `usage: sss init [flags] <profile>
       sss init -rc <sesstok rc> [-mfa-key <key>] [profile]

Values not given by flags or -rc are prompted for (secrets without echo).
For a profile already in the keychain, an empty answer keeps the stored value,
so "sss init <profile>" also rotates the access key.`)
		fs.PrintDefaults()
	}
	fs.Parse(args)

	sec := &Secret{}
	profile := fs.Arg(0)
	if *rc != "" {
		out, err := exec.Command("sesstok", "-r", *rc, "--dumprc").Output()
		if err != nil {
			return fmt.Errorf("sesstok --dumprc: %w", err)
		}
		var r struct {
			AccessKeyID     string `json:"accessKeyID"`
			SecretAccessKey string `json:"secretAccessKey"`
			MFASerial       string `json:"mfaSerial"`
			ProfileName     string `json:"profileName"`
		}
		if err := json.Unmarshal(out, &r); err != nil {
			return fmt.Errorf("parse sesstok rc: %w", err)
		}
		sec = &Secret{AccessKeyID: r.AccessKeyID, SecretAccessKey: r.SecretAccessKey, MFASerial: r.MFASerial}
		if profile == "" {
			profile = r.ProfileName
		}
	}
	if profile == "" {
		fs.Usage()
		os.Exit(2)
	}
	if err := validateProfileName(profile); err != nil {
		return err
	}

	// Values already in the keychain become defaults for the prompts.
	cur, err := loadSecret(profile)
	if err != nil {
		// A previous init may have stopped after writing only the temporary item.
		if cur, err = loadSecret(profile + ".new"); err != nil {
			cur = &Secret{}
		}
	}
	if *accessKeyID != "" {
		sec.AccessKeyID = *accessKeyID
	}
	if *mfaSerial != "" {
		sec.MFASerial = *mfaSerial
	}
	if *mfaKey != "" {
		if sec.TOTPSecret, err = readKeychain("mfa.cli", *mfaKey); err != nil {
			return err
		}
	}

	in := newPrompter()
	if sec.AccessKeyID == "" {
		if sec.AccessKeyID, err = in.ask("AWS access key ID", cur.AccessKeyID, false); err != nil {
			return err
		}
	}
	if sec.SecretAccessKey == "" {
		// A new access key ID never pairs with the stored secret.
		def := ""
		if sec.AccessKeyID == cur.AccessKeyID {
			def = cur.SecretAccessKey
		}
		if sec.SecretAccessKey, err = in.ask("AWS secret access key", def, true); err != nil {
			return err
		}
	}
	if sec.MFASerial == "" {
		if sec.MFASerial, err = in.ask("MFA device ARN (arn:aws:iam::<account>:mfa/<name>)", cur.MFASerial, false); err != nil {
			return err
		}
	}
	if sec.TOTPSecret == "" {
		if sec.TOTPSecret, err = in.ask("TOTP secret (base32)", cur.TOTPSecret, true); err != nil {
			return err
		}
	}

	if !strings.HasPrefix(sec.MFASerial, "arn:") {
		return fmt.Errorf("MFA device must be an ARN: %q", sec.MFASerial)
	}
	if _, err := decodeTOTPSecret(sec.TOTPSecret); err != nil {
		return err
	}
	if *sec == *cur {
		fmt.Println("keychain already has these values; not rewriting it")
	} else if err := storeSecret(profile, sec); err != nil {
		return err
	} else {
		fmt.Printf("stored %s in keychain (service %q)\n", profile, keychainService)
	}

	release, err := lockState()
	if err != nil {
		return err
	}
	defer release()
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	p := Profile{Name: profile, Duration: int32(*duration)}
	if i := slices.IndexFunc(cfg.Profiles, func(x Profile) bool { return x.Name == profile }); i >= 0 {
		if *duration == 0 {
			p.Duration = cfg.Profiles[i].Duration
		}
		cfg.Profiles[i] = p
	} else {
		cfg.Profiles = append(cfg.Profiles, p)
	}
	if err := saveJSON(filepath.Join(configDir(), "config.json"), cfg); err != nil {
		return err
	}
	fmt.Printf("%s is in %s\n", profile, filepath.Join(configDir(), "config.json"))
	fmt.Printf("check it with: sss refresh -f %s\n", profile)
	return nil
}

// cmdRemove forgets a profile in sss. The section in ~/.aws/credentials is left
// alone; it simply stops being refreshed.
func cmdRemove(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sss remove <profile>")
	}
	profile := args[0]
	if err := validateProfileName(profile); err != nil {
		return err
	}
	kc, err := loginKeychain()
	if err != nil {
		return err
	}
	for _, account := range []string{profile, profile + ".new"} {
		if err := deleteSecret(kc, account); err != nil {
			return fmt.Errorf("keychain %s/%s: %w", keychainService, account, err)
		}
	}
	release, err := lockState()
	if err != nil {
		return err
	}
	defer release()
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	cfg.Profiles = slices.DeleteFunc(cfg.Profiles, func(p Profile) bool { return p.Name == profile })
	if err := saveJSON(filepath.Join(configDir(), "config.json"), cfg); err != nil {
		return err
	}
	state := loadState()
	delete(state.Profiles, profile)
	if err := saveJSON(statePath(), state); err != nil {
		return err
	}
	fmt.Printf("removed %s from the keychain and %s\n", profile, configDir())
	return nil
}

func cmdTOTP(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sss otp <profile>")
	}
	sec, err := loadSecret(args[0])
	if err != nil {
		return err
	}
	key, err := decodeTOTPSecret(sec.TOTPSecret)
	if err != nil {
		return err
	}
	fmt.Println(totp(key, time.Now()))
	return nil
}

const usage = `usage: sss <command> [args]

commands:
  refresh [-f] [-notify] [profile...]  refresh tokens that expire soon (default command)
  status                               show token expirations
  init [-rc <rc>] [-mfa-key <key>] <profile>
                                       register or update a profile (prompts for missing values)
  remove <profile>                     delete a profile from the keychain and config
  otp <profile>                        print the current TOTP code
  install [-interval sec]              install the LaunchAgent (default every 900s)
  uninstall                            remove the LaunchAgent
`

func main() {
	args := os.Args[1:]
	cmd := "refresh"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "refresh":
		err = cmdRefresh(args)
	case "status":
		err = cmdStatus()
	case "init":
		err = cmdInit(args)
	case "remove":
		err = cmdRemove(args)
	case "otp":
		err = cmdTOTP(args)
	case "install":
		fs := flag.NewFlagSet("install", flag.ExitOnError)
		interval := fs.Int("interval", 900, "StartInterval in seconds")
		fs.Parse(args)
		err = installAgent(*interval)
	case "uninstall":
		err = uninstallAgent()
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sss:", err)
		os.Exit(1)
	}
}
