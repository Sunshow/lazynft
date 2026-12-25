package util

import (
	"os"
	"os/exec"
	"runtime"
	"strings"

	osc52 "github.com/aymanbagabas/go-osc52/v2"
)

// CopyToClipboard copies text using both OSC 52 terminal escape sequences (works over SSH/tmux/modern terminals)
// and native OS clipboard utilities (pbcopy on macOS, clip.exe on Windows/WSL, wl-copy/xclip/xsel on Linux).
func CopyToClipboard(text string) error {
	// 1. Always emit OSC 52 to stderr so terminal emulators (Ghostty, iTerm2, WezTerm, Windows Terminal, Kitty, Alacritty)
	// receive clipboard text even inside SSH sessions.
	seq := osc52.New(text)
	if os.Getenv("TMUX") != "" {
		seq = seq.Tmux()
	}
	_, oscErr := seq.WriteTo(os.Stderr)

	// 2. Try native OS clipboard utility for best local integration.
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		if p, err := exec.LookPath("pbcopy"); err == nil {
			cmd = exec.Command(p)
		}
	case "windows":
		if p, err := exec.LookPath("clip.exe"); err == nil {
			cmd = exec.Command(p)
		} else if p, err := exec.LookPath("clip"); err == nil {
			cmd = exec.Command(p)
		}
	default:
		// Linux / BSD / WSL
		if p, err := exec.LookPath("wl-copy"); err == nil && os.Getenv("WAYLAND_DISPLAY") != "" {
			cmd = exec.Command(p)
		} else if p, err := exec.LookPath("xclip"); err == nil && os.Getenv("DISPLAY") != "" {
			cmd = exec.Command(p, "-selection", "clipboard")
		} else if p, err := exec.LookPath("xsel"); err == nil && os.Getenv("DISPLAY") != "" {
			cmd = exec.Command(p, "--clipboard", "--input")
		} else if p, err := exec.LookPath("clip.exe"); err == nil {
			// WSL
			cmd = exec.Command(p)
		}
	}

	if cmd != nil {
		cmd.Stdin = strings.NewReader(text)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}

	return oscErr
}
