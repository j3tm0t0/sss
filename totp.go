package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

const totpPeriod = 30

// decodeTOTPSecret accepts base32 secrets the way authenticator apps do:
// case-insensitive, spaces ignored, padding optional.
func decodeTOTPSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	s = strings.TrimRight(s, "=")
	if r := len(s) % 8; r != 0 {
		s += strings.Repeat("=", 8-r)
	}
	key, err := base32.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid TOTP secret: %w", err)
	}
	return key, nil
}

// totp implements RFC 6238 with SHA-1, 6 digits, 30 second steps.
func totp(key []byte, t time.Time) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/totpPeriod))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1000000)
}

// freshTOTP returns a code and its time step. It waits for the next step when
// the current code is about to expire, so STS never receives a code that rolls
// over in flight, and when the step was already used (AWS rejects a code that
// was used before on the same MFA device).
func freshTOTP(secret string, lastStep int64) (string, int64, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", 0, err
	}
	now := time.Now()
	if left := totpPeriod - now.Unix()%totpPeriod; left < 5 {
		now = sleepUntil(now.Unix() + left)
	}
	// The step bound ignores a lastStep far ahead, e.g. after the clock was set back.
	if step := now.Unix() / totpPeriod; step <= lastStep && lastStep-step < 2 {
		now = sleepUntil((lastStep + 1) * totpPeriod)
	}
	return totp(key, now), now.Unix() / totpPeriod, nil
}

func sleepUntil(unix int64) time.Time {
	time.Sleep(time.Until(time.Unix(unix, 0)) + 200*time.Millisecond)
	return time.Now()
}
