package backend

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/sunshow/lazynft/internal/model"
	"github.com/sunshow/lazynft/internal/parser"
)

// SSHBackend manages a remote Linux server's nftables from macOS, Windows, or Linux over OpenSSH.
type SSHBackend struct {
	Host         string
	Port         string
	IdentityFile string
	 useSudo     bool
}

func NewSSHBackend(host, port, identityFile string, useSudo bool) *SSHBackend {
	host = strings.TrimSpace(host)
	// If user connects as root@..., sudo is optional unless explicitly requested,
	// whereas non-root users typically need sudo.
	if !strings.HasPrefix(host, "root@") && !useSudo {
		useSudo = true
	}
	return &SSHBackend{
		Host:         host,
		Port:         strings.TrimSpace(port),
		IdentityFile: strings.TrimSpace(identityFile),
		useSudo:      useSudo,
	}
}

func (s *SSHBackend) Kind() ModeKind         { return ModeSSH }
func (s *SSHBackend) UseSudo() bool          { return s.useSudo }
func (s *SSHBackend) SupportsRollback() bool { return true }

func (s *SSHBackend) Label() string {
	if s.Port != "" && s.Port != "22" {
		return fmt.Sprintf("SSH (%s:%s)", s.Host, s.Port)
	}
	return fmt.Sprintf("SSH (%s)", s.Host)
}

func (s *SSHBackend) sshArgs(remoteCmd string) []string {
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
		"-o", "ServerAliveInterval=15",
	}
	if s.Port != "" {
		args = append(args, "-p", s.Port)
	}
	if s.IdentityFile != "" {
		args = append(args, "-i", s.IdentityFile)
	}
	args = append(args, s.Host, remoteCmd)
	return args
}

func (s *SSHBackend) remoteNFTPrefix() string {
	if s.useSudo {
		return "PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin sudo -n nft"
	}
	return "PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin nft"
}

func (s *SSHBackend) runSSH(ctx context.Context, timeout time.Duration, stdin string, remoteCmd string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	sshBin := "ssh"
	if p, err := exec.LookPath("ssh"); err == nil {
		sshBin = p
	}
	cmd := exec.CommandContext(cctx, sshBin, s.sshArgs(remoteCmd)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return out, fmt.Errorf("%s", msg)
	}
	return out, nil
}

func (s *SSHBackend) LoadRuleset(ctx context.Context) (*model.Ruleset, error) {
	nft := s.remoteNFTPrefix()
	out, err := s.runSSH(ctx, 12*time.Second, "", nft+" -j -a list ruleset")
	if err == nil {
		if len(bytes.TrimSpace(out)) == 0 {
			return &model.Ruleset{Tables: []*model.Table{}}, nil
		}
		if rs, perr := parser.ParseJSON(out); perr == nil {
			return rs, nil
		}
	}

	// Fallback to text format if remote nft lacks JSON support
	outText, errText := s.runSSH(ctx, 12*time.Second, "", nft+" -a list ruleset")
	if errText != nil {
		return nil, errText
	}
	return parser.ParseText(string(outText))
}

func (s *SSHBackend) ValidateCommands(ctx context.Context, cmds []string) error {
	if len(cmds) == 0 {
		return nil
	}
	script := strings.Join(cmds, "\n") + "\n"
	_, err := s.runSSH(ctx, 12*time.Second, script, s.remoteNFTPrefix()+" -c -f -")
	if err != nil {
		return fmt.Errorf("远程内核语法预检失败:\n%w", err)
	}
	return nil
}

func (s *SSHBackend) ApplyCommands(ctx context.Context, cmds []string) error {
	if len(cmds) == 0 {
		return nil
	}
	script := strings.Join(cmds, "\n") + "\n"
	_, err := s.runSSH(ctx, 15*time.Second, script, s.remoteNFTPrefix()+" -f -")
	if err != nil {
		return fmt.Errorf("远程应用 nft 事务失败:\n%w", err)
	}
	return nil
}

func (s *SSHBackend) ApplyWithRollback(ctx context.Context, cmds []string, timeoutSec int) (func() error, error) {
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	if len(cmds) == 0 {
		return func() error { return nil }, nil
	}
	nft := s.remoteNFTPrefix()
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	snapPath := "/tmp/.lazynft_snap_" + stamp + ".nft"
	lockPath := "/tmp/.lazynft_lock_" + stamp

	// 1. Create remote snapshot + lock file + apply stdin atomically + launch background deadman timer in one SSH round-trip!
	remoteScript := fmt.Sprintf(
		"set -e; "+
			"{ echo 'flush ruleset'; %s list ruleset; } > %s; "+
			"chmod 600 %s; "+
			"echo pending > %s; "+
			"%s -f -; "+
			"nohup sh -c 'sleep %d && if [ -f %s ]; then %s -f %s; fi; rm -f %s %s' >/dev/null 2>&1 </dev/null &",
		nft, snapPath,
		snapPath,
		lockPath,
		nft,
		timeoutSec, lockPath, nft, snapPath, lockPath, snapPath,
	)

	stdin := strings.Join(cmds, "\n") + "\n"
	if _, err := s.runSSH(ctx, 15*time.Second, stdin, remoteScript); err != nil {
		// Cleanup snapshot/lock best-effort
		_, _ = s.runSSH(context.Background(), 5*time.Second, "", fmt.Sprintf("rm -f %s %s", lockPath, snapPath))
		return nil, fmt.Errorf("远程安全提交失败:\n%w", err)
	}

	cancelFn := func() error {
		_, err := s.runSSH(context.Background(), 8*time.Second, "", fmt.Sprintf("rm -f %s %s", lockPath, snapPath))
		return err
	}
	return cancelFn, nil
}
