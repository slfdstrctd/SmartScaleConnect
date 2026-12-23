package internal

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

const captchaName = "captcha.png"

var prompt func(text string, image []byte) (string, error)

// EnablePrompt allows accounts to ask for verification codes, if there is someone to answer.
// Don't use it when STDIN is read by someone else.
func EnablePrompt() {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		prompt = askTerminal
	}
}

func askTerminal(text string, image []byte) (string, error) {
	if image != nil {
		if err := os.WriteFile(captchaName, image, 0644); err != nil {
			return "", err
		}
		defer os.Remove(captchaName)

		text += " from " + captchaName
	}

	// STDOUT may be used for data
	fmt.Fprint(os.Stderr, text+": ")

	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line), err
}
