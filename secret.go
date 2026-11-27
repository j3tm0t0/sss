package main

// Secret is what sss keeps per profile outside ~/.config/sss/config.json:
// the IAM long-term key and the TOTP seed. On macOS it lives in the login
// keychain; on Linux in a 0600 file, optionally encrypted by systemd-creds.
type Secret struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	MFASerial       string `json:"mfa_serial"`
	TOTPSecret      string `json:"totp_secret"`
}
