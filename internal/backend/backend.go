package backend

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/sunshow/lazynft/internal/model"
)

// ModeKind identifies the active backend mode.
type ModeKind string

const (
	ModeLocal   ModeKind = "local"
	ModeSSH     ModeKind = "ssh"
	ModeSandbox ModeKind = "sandbox"
)

// Backend abstracts local kernel nftables, remote SSH nftables, and cross-platform sandbox simulation.
type Backend interface {
	Kind() ModeKind
	Label() string
	UseSudo() bool
	SupportsRollback() bool
	LoadRuleset(ctx context.Context) (*model.Ruleset, error)
	ValidateCommands(ctx context.Context, cmds []string) error
	ApplyCommands(ctx context.Context, cmds []string) error
	ApplyWithRollback(ctx context.Context, cmds []string, timeoutSec int) (cancel func() error, err error)
}

// ConnectOptions specifies initial CLI or runtime target connection options.
type ConnectOptions struct {
	ForceSandbox bool
	EmptySandbox bool
	FilePath     string

	UseSudo bool

	SSHHost         string // e.g. "root@192.168.1.10" or ssh config alias
	SSHPort         string // e.g. "22"
	SSHIdentityFile string // e.g. "~/.ssh/id_ed25519"
	SSHSudo         bool
}

// AutoSelectBackend picks the best backend on startup based on OS, privileges, and CLI flags.
func AutoSelectBackend(ctx context.Context, opts ConnectOptions) (Backend, *model.Ruleset, string, error) {
	// 1. Explicit SSH target
	if strings.TrimSpace(opts.SSHHost) != "" {
		sb := NewSSHBackend(opts.SSHHost, opts.SSHPort, opts.SSHIdentityFile, opts.SSHSudo)
		rs, err := sb.LoadRuleset(ctx)
		if err != nil {
			return nil, nil, "", fmt.Errorf("SSH 连接或读取远程 nftables 失败 (%s): %w", opts.SSHHost, err)
		}
		return sb, rs, fmt.Sprintf("已通过 SSH 连接远程主机 %s", sb.Label()), nil
	}

	// 2. Explicit file import -> Sandbox composer
	if strings.TrimSpace(opts.FilePath) != "" {
		sb, err := NewSandboxFromFile(opts.FilePath)
		if err != nil {
			return nil, nil, "", err
		}
		rs, _ := sb.LoadRuleset(ctx)
		return sb, rs, fmt.Sprintf("已加载规则文件 %s 进入编排模式 (按 w 导出 / 按 C 切换目标)", opts.FilePath), nil
	}

	// 3. Explicit sandbox flag
	if opts.ForceSandbox {
		var initRS *model.Ruleset
		if opts.EmptySandbox {
			initRS = &model.Ruleset{Version: "sandbox", Tables: []*model.Table{}}
		} else {
			initRS = model.NewDemoRuleset()
		}
		sb := NewSandboxBackend(initRS, "")
		return sb, initRS.Clone(), "已进入离线沙盒编排模式 (支持完整可视化构建、模拟执行、复制 nft 命令与导出脚本)", nil
	}

	// 4. Auto-detect Local Linux `nft`
	if runtime.GOOS == "linux" {
		if nftBin := FindLocalNFTBinary(); nftBin != "" {
			useSudo := opts.UseSudo || os.Geteuid() != 0
			lb := NewLocalBackend(nftBin, useSudo)
			if rs, err := lb.LoadRuleset(ctx); err == nil {
				return lb, rs, "已连接本机 Linux 内核 nftables (所有变更先进入待提交事务队列，安全可控)", nil
			} else {
				// Fallback to sandbox so non-root users without passwordless sudo still open the TUI smoothly!
				sb := NewSandboxBackend(model.NewDemoRuleset(), "")
				initRS, _ := sb.LoadRuleset(ctx)
				msg := fmt.Sprintf("本机 nft 读取需 root/sudo 权限 (%v)，已自动进入沙盒编排模式（可用 sudo lazynft 启动，或按 C 切换）", err)
				return sb, initRS, msg, nil
			}
		}
	}

	// 5. macOS / Windows / non-nft host -> Cross-platform Sandbox + SSH ready!
	sb := NewSandboxBackend(model.NewDemoRuleset(), "")
	initRS, _ := sb.LoadRuleset(ctx)
	msg := fmt.Sprintf("当前系统 (%s/%s) 已启用沙盒与语法编排模式 — 按 [y] 复制命令，按 [C] 一键连接远程 Linux SSH 服务器", runtime.GOOS, runtime.GOARCH)
	return sb, initRS, msg, nil
}
