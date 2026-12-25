package backend

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sunshow/lazynft/internal/model"
	"github.com/sunshow/lazynft/internal/parser"
)

// LocalBackend interacts directly with the local Linux `nft` binary using atomic transactions (`nft -f -`).
type LocalBackend struct {
	nftPath string
	useSudo bool
}

// FindLocalNFTBinary locates `nft` in PATH or standard sbin directories.
func FindLocalNFTBinary() string {
	if p, err := exec.LookPath("nft"); err == nil {
		return p
	}
	for _, candidate := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/local/sbin/nft"} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

func NewLocalBackend(nftPath string, useSudo bool) *LocalBackend {
	if nftPath == "" {
		nftPath = FindLocalNFTBinary()
		if nftPath == "" {
			nftPath = "nft"
		}
	}
	return &LocalBackend{
		nftPath: nftPath,
		useSudo: useSudo,
	}
}

func (l *LocalBackend) Kind() ModeKind         { return ModeLocal }
func (l *LocalBackend) UseSudo() bool          { return l.useSudo }
func (l *LocalBackend) SupportsRollback() bool { return true }

func (l *LocalBackend) Label() string {
	if l.useSudo {
		return "LOCAL (sudo nft)"
	}
	return "LOCAL (nft)"
}

func (l *LocalBackend) buildCmd(ctx context.Context, nonInteractiveSudo bool, args ...string) *exec.Cmd {
	if l.useSudo {
		sudoArgs := []string{}
		if nonInteractiveSudo {
			sudoArgs = append(sudoArgs, "-n")
		}
		sudoArgs = append(sudoArgs, l.nftPath)
		sudoArgs = append(sudoArgs, args...)
		return exec.CommandContext(ctx, "sudo", sudoArgs...)
	}
	return exec.CommandContext(ctx, l.nftPath, args...)
}

func (l *LocalBackend) LoadRuleset(ctx context.Context) (*model.Ruleset, error) {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	// Prefer `nft -j -a list ruleset`
	cmd := l.buildCmd(cctx, true, "-j", "-a", "list", "ruleset")
	out, err := cmd.CombinedOutput()
	if err == nil {
		if len(bytes.TrimSpace(out)) == 0 {
			return &model.Ruleset{Tables: []*model.Table{}}, nil
		}
		if rs, perr := parser.ParseJSON(out); perr == nil {
			return rs, nil
		}
	}

	// Fallback to text `nft -a list ruleset` if libjansson JSON wasn't compiled into nft
	cmdText := l.buildCmd(cctx, true, "-a", "list", "ruleset")
	outText, errText := cmdText.CombinedOutput()
	if errText != nil {
		return nil, fmt.Errorf("%s", strings.TrimSpace(string(outText)))
	}
	return parser.ParseText(string(outText))
}

func (l *LocalBackend) ValidateCommands(ctx context.Context, cmds []string) error {
	if len(cmds) == 0 {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	script := strings.Join(cmds, "\n") + "\n"
	cmd := l.buildCmd(cctx, true, "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("内核语法预检失败:\n%s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (l *LocalBackend) ApplyCommands(ctx context.Context, cmds []string) error {
	if len(cmds) == 0 {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	script := strings.Join(cmds, "\n") + "\n"
	cmd := l.buildCmd(cctx, true, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("执行 nft 原子事务失败:\n%s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (l *LocalBackend) ApplyWithRollback(ctx context.Context, cmds []string, timeoutSec int) (func() error, error) {
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	// 1. Snapshot current ruleset text
	snapCmd := l.buildCmd(ctx, true, "list", "ruleset")
	snapOut, err := snapCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("创建回滚快照失败: %s", strings.TrimSpace(string(snapOut)))
	}

	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	snapFile := filepath.Join(os.TempDir(), ".lazynft_snap_"+stamp+".nft")
	lockFile := filepath.Join(os.TempDir(), ".lazynft_lock_"+stamp)

	rollbackContent := "flush ruleset\n" + string(snapOut) + "\n"
	if err := os.WriteFile(snapFile, []byte(rollbackContent), 0600); err != nil {
		return nil, fmt.Errorf("写入回滚文件失败: %w", err)
	}
	if err := os.WriteFile(lockFile, []byte("pending"), 0600); err != nil {
		_ = os.Remove(snapFile)
		return nil, err
	}

	// 2. Apply new transaction first
	if err := l.ApplyCommands(ctx, cmds); err != nil {
		_ = os.Remove(lockFile)
		_ = os.Remove(snapFile)
		return nil, err
	}

	// 3. Start background deadman rollback timer
	applyCmd := fmt.Sprintf("%q -f %q", l.nftPath, snapFile)
	if l.useSudo {
		applyCmd = "sudo -n " + applyCmd
	}
	shScript := fmt.Sprintf("sleep %d && if [ -f %q ]; then %s; fi; rm -f %q %q",
		timeoutSec, lockFile, applyCmd, lockFile, snapFile)
	bg := exec.Command("sh", "-c", shScript)
	_ = bg.Start()

	cancelFn := func() error {
		_ = os.Remove(lockFile)
		_ = os.Remove(snapFile)
		return nil
	}
	return cancelFn, nil
}
