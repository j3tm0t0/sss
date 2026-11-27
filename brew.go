package main

import (
	"path/filepath"
	"strings"
)

// stableBrewPath maps a Homebrew Cellar path (<prefix>/Cellar/sss/<ver>/bin/sss)
// to the version-independent symlink <prefix>/bin/sss. The Cellar path
// disappears on `brew upgrade`, which would leave the plist pointing nowhere.
// Any other path is returned unchanged.
func stableBrewPath(exe string) string {
	prefix, _, ok := strings.Cut(exe, "/Cellar/")
	if !ok {
		return exe
	}
	link := filepath.Join(prefix, "bin", filepath.Base(exe))
	if real, err := filepath.EvalSymlinks(link); err == nil && real == exe {
		return link
	}
	return exe
}
