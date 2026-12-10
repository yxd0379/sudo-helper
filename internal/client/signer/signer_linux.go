//go:build linux

package signer

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// NewPlatformSigner returns the Linux out-of-band confirmation signer.
func NewPlatformSigner() Signer {
	return &KeystoreSigner{
		PromptFunc: promptLinuxOutOfBand,
	}
}

// SetupPlatformKeySecret prompts for a passphrase via /dev/tty or pinentry on Linux.
func SetupPlatformKeySecret(keyID string) (string, error) {
	return SetupKeySecret(keyID, true)
}

// SetupKeySecret prompts for a passphrase on Linux.
func SetupKeySecret(keyID string, _ bool) (string, error) {
	req := ApprovalRequest{
		Host:     "local-setup",
		ServerID: "new-key",
		KeyID:    keyID,
		Program:  "Create encrypted signing key",
	}
	return promptLinuxOutOfBand(req)
}

func promptLinuxOutOfBand(req ApprovalRequest) (string, error) {
	summary := FormatSummary(req)
	if p, err := exec.LookPath("pinentry"); err == nil {
		return runPinentry(p, summary)
	}
	if (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") {
		if z, err := exec.LookPath("zenity"); err == nil {
			return runZenity(z, summary)
		}
		if k, err := exec.LookPath("kdialog"); err == nil {
			return runKdialog(k, summary)
		}
	}
	return readPassphraseFromTTY(summary)
}

func runPinentry(bin, summary string) (string, error) {
	desc := strings.ReplaceAll(summary, "\n", "%0A")
	script := fmt.Sprintf("SETTITLE sudo-helper approval\nSETDESC %s\nSETPROMPT Passphrase:\nGETPIN\nBYE\n", desc)
	cmd := exec.Command(bin)
	cmd.Stdin = strings.NewReader(script)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", ErrCancelled
	}
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.HasPrefix(line, "D ") {
			return strings.TrimPrefix(line, "D "), nil
		}
		if strings.HasPrefix(line, "ERR ") {
			return "", ErrCancelled
		}
	}
	return "", ErrCancelled
}

func runZenity(bin, summary string) (string, error) {
	cmd := exec.Command(bin, "--entry", "--hide-text", "--title=sudo-helper approval", "--text="+summary)
	out, err := cmd.Output()
	if err != nil {
		return "", ErrCancelled
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

func runKdialog(bin, summary string) (string, error) {
	cmd := exec.Command(bin, "--password", summary, "--title", "sudo-helper approval")
	out, err := cmd.Output()
	if err != nil {
		return "", ErrCancelled
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

func readPassphraseFromTTY(summary string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("no GUI prompt (pinentry/zenity/kdialog) or interactive /dev/tty available; refusing stdin prompt")
	}
	defer tty.Close()

	_, _ = fmt.Fprintf(tty, "\n=== sudo-helper approval ===\n%s\nEnter key passphrase: ", summary)
	sttyOff := exec.Command("stty", "-echo")
	sttyOff.Stdin = tty
	_ = sttyOff.Run()
	defer func() {
		sttyOn := exec.Command("stty", "echo")
		sttyOn.Stdin = tty
		_ = sttyOn.Run()
		_, _ = fmt.Fprintln(tty)
	}()

	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil {
		return "", ErrCancelled
	}
	return strings.TrimRight(line, "\r\n"), nil
}
