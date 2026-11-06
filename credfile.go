package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var sectionRe = regexp.MustCompile(`^\s*\[\s*([^\]]+?)\s*\]`)

func sectionBounds(lines []string, name string) (start, end int) {
	start = -1
	for i, l := range lines {
		m := sectionRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if start >= 0 {
			return start, i
		}
		if m[1] == name {
			start = i
		}
	}
	if start < 0 {
		return -1, -1
	}
	return start, len(lines)
}

// readCredValue returns key's value in [section], or "" if absent.
func readCredValue(content, section, key string) string {
	lines := strings.Split(content, "\n")
	start, end := sectionBounds(lines, section)
	if start < 0 {
		return ""
	}
	re := keyRe(key)
	for _, l := range lines[start+1 : end] {
		if m := re.FindStringSubmatch(l); m != nil {
			return strings.TrimSpace(m[2])
		}
	}
	return ""
}

func keyRe(key string) *regexp.Regexp {
	return regexp.MustCompile(`^(\s*` + regexp.QuoteMeta(key) + `\s*=)(.*)$`)
}

// updateSection sets keys in [section] and leaves every other line untouched,
// including comments and alignment, so a hand-maintained file survives.
func updateSection(content, section string, kv [][2]string) string {
	lines := strings.Split(content, "\n")
	start, end := sectionBounds(lines, section)
	if start < 0 {
		var b strings.Builder
		b.WriteString(content)
		if content != "" && !strings.HasSuffix(content, "\n") {
			b.WriteString("\n")
		}
		b.WriteString("\n[" + section + "]\n")
		for _, p := range kv {
			b.WriteString(p[0] + " = " + p[1] + "\n")
		}
		return b.String()
	}

	var missing []string
	for _, p := range kv {
		re := keyRe(p[0])
		found := false
		for i := start + 1; i < end; i++ {
			if m := re.FindStringSubmatch(lines[i]); m != nil {
				lines[i] = m[1] + " " + p[1]
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, p[0]+" = "+p[1])
		}
	}
	if len(missing) > 0 {
		// Insert after the last non-blank line so blank separators stay in place.
		at := end
		for at > start+1 && strings.TrimSpace(lines[at-1]) == "" {
			at--
		}
		lines = append(lines[:at], append(missing, lines[at:]...)...)
	}
	return strings.Join(lines, "\n")
}

// writeFileAtomic replaces the real file behind any symlinks via rename.
// The result is always 0600 because every file sss writes holds or describes secrets.
func writeFileAtomic(path string, data []byte) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		// A dangling symlink would be replaced by a regular file and stop
		// pointing at the shared location, so refuse instead.
		if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink to a missing file", path)
		}
		real = path
	}
	removeStaleTemps(filepath.Dir(real))
	tmp, err := os.CreateTemp(filepath.Dir(real), ".sss-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), real)
}

// removeStaleTemps deletes temp files left by a killed run, so plaintext
// tokens do not linger (and sync through Dropbox) next to the credentials.
func removeStaleTemps(dir string) {
	matches, _ := filepath.Glob(filepath.Join(dir, ".sss-*"))
	for _, m := range matches {
		if fi, err := os.Lstat(m); err == nil && fi.Mode().IsRegular() && time.Since(fi.ModTime()) > 10*time.Minute {
			os.Remove(m)
		}
	}
}
