package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

type prompter struct {
	r   *bufio.Reader
	tty bool
}

func newPrompter() *prompter {
	return &prompter{r: bufio.NewReader(os.Stdin), tty: term.IsTerminal(int(os.Stdin.Fd()))}
}

// ask reads one line; hidden input is not echoed on a terminal. Without a
// terminal, answers are read line by line from stdin so init can be scripted.
func (p *prompter) ask(label, def string, hidden bool) (string, error) {
	switch {
	case def != "" && hidden:
		label += " [keep current]"
	case def != "":
		label += " [" + def + "]"
	}
	fmt.Fprint(os.Stderr, label+": ")
	var line string
	if hidden && p.tty {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		line = string(b)
	} else {
		s, err := p.r.ReadString('\n')
		if err != nil && !(errors.Is(err, io.EOF) && s != "") {
			return "", fmt.Errorf("%s: %w", label, err)
		}
		line = s
	}
	if v := strings.TrimSpace(line); v != "" {
		return v, nil
	}
	if def == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	return def, nil
}
