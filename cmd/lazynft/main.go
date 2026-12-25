package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/sunshow/lazynft/internal/backend"
	"github.com/sunshow/lazynft/internal/model"
	"github.com/sunshow/lazynft/internal/ui"
)

var Version = "0.1.0"

func main() {
	var (
		sshHost      string
		sshPort      string
		sshKey       string
		useSudo      bool
		forceSandbox bool
		emptySandbox bool
		filePath     string
		exportPath   string
		lang         string
		showVersion  bool
	)

	flag.StringVar(&sshHost, "ssh", "", "通过 OpenSSH 管理远程 Linux 主机的 nftables (如 root@192.168.1.10 或 ~/.ssh/config 别名)")
	flag.StringVar(&sshPort, "port", "22", "SSH 远程端口 (配合 --ssh 使用)")
	flag.StringVar(&sshKey, "identity", "", "SSH 私钥路径 (配合 --ssh 使用，默认自动使用 SSH Agent)")
	flag.BoolVar(&useSudo, "sudo", false, "强制使用 sudo 调用 nft (非 root 用户默认自动开启)")
	flag.BoolVar(&forceSandbox, "sandbox", false, "强制启动跨平台离线沙盒/语法编排模式")
	flag.BoolVar(&emptySandbox, "empty", false, "启动空白沙盒画布 (配合 --sandbox 使用)")
	flag.StringVar(&filePath, "file", "", "加载本地 .nft 规则文件或 `nft -j list ruleset` JSON 文件进入可视化编排")
	flag.StringVar(&exportPath, "export", "", "非交互式直接转换并导出标准 /etc/nftables.conf 脚本至指定路径后退出")
	flag.StringVar(&lang, "lang", "cn", "界面默认语言: cn (中文) 或 en (English)，运行中随时可按 L 键切换")
	flag.BoolVar(&showVersion, "version", false, "显示版本信息")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "lazynft v%s — 跨平台零语法负担的可视化 nftables TUI 管理与编排工具\n\n", Version)
		fmt.Fprintf(os.Stderr, "用法示例:\n")
		fmt.Fprintf(os.Stderr, "  lazynft                          # 自动检测: Linux 下直连本机 nft，macOS/Windows 下启动沙盒编排器\n")
		fmt.Fprintf(os.Stderr, "  sudo lazynft                     # Linux 本机以 root 权限直接管理内核防火墙\n")
		fmt.Fprintf(os.Stderr, "  lazynft --ssh root@10.0.1.5      # 从 macOS / Windows / Linux 远程可视化管理服务器防火墙\n")
		fmt.Fprintf(os.Stderr, "  lazynft --file /etc/nftables.conf # 加载现有配置文件做可视化审计、编辑与命令提取\n")
		fmt.Fprintf(os.Stderr, "  lazynft --sandbox --empty        # 打开空白画布从零编排防火墙并导出脚本\n\n")
		fmt.Fprintf(os.Stderr, "参数选项:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if showVersion {
		fmt.Printf("lazynft v%s\n", Version)
		return
	}

	if emptySandbox {
		forceSandbox = true
	}

	opts := backend.ConnectOptions{
		ForceSandbox:    forceSandbox,
		EmptySandbox:    emptySandbox,
		FilePath:        filePath,
		UseSudo:         useSudo,
		SSHHost:         sshHost,
		SSHPort:         sshPort,
		SSHIdentityFile: sshKey,
		SSHSudo:         useSudo,
	}

	be, initialRS, startupMsg, err := backend.AutoSelectBackend(context.Background(), opts)
	if err != nil {
		// If explicit SSH/file failed on CLI, print clear error; user can also omit flag and connect inside UI
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}

	// Non-interactive export utility mode (`--file foo.json --export out.nft` or `--sandbox --export demo.nft`)
	if exportPath != "" {
		if initialRS == nil {
			initialRS = model.NewDemoRuleset()
		}
		script := initialRS.RenderDeclarativeScript(true)
		if exportPath == "-" {
			fmt.Print(script)
			return
		}
		if err := os.WriteFile(exportPath, []byte(script), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "导出文件失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[OK] 已导出规则脚本至 %s\n", exportPath)
		return
	}

	app := ui.NewAppModel(be, initialRS, startupMsg, lang)
	p := tea.NewProgram(app, tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "TUI 运行错误: %v\n", err)
		os.Exit(1)
	}
}
