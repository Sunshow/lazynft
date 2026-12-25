package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// ConnectTab selects one of the 4 connection/file modes in ConnectModal.
type ConnectTab int

const (
	ConnTabSSH ConnectTab = iota
	ConnTabLocal
	ConnTabSandbox
	ConnTabFile
)

// ConnectAction describes what the user chose when submitting ConnectModal.
type ConnectAction struct {
	Tab          ConnectTab
	SSHHost      string
	SSHPort      string
	SSHKey       string
	UseSudo      bool
	EmptySandbox bool
	FilePath     string
	IsExport     bool
	FlushHeader  bool
}

// ConnectModal allows hot-switching between Remote SSH, Local Linux nft, Sandbox, and File Import/Export.
type ConnectModal struct {
	Tab         ConnectTab
	FocusRow    int
	InSSHHost   textinput.Model
	InSSHPort   textinput.Model
	InSSHKey    textinput.Model
	UseSudo     bool
	SandboxMode int // 0=Demo ruleset, 1=Empty ruleset
	FileOpMode  int // 0=Export save .nft, 1=Import load .nft/.json
	FlushHeader bool
	InFilePath  textinput.Model
	ErrMsg      string
}

func NewConnectModal(defaultTab ConnectTab, defaultFile string) *ConnectModal {
	if defaultFile == "" {
		defaultFile = "./nftables.conf"
	}
	m := &ConnectModal{
		Tab:         defaultTab,
		FocusRow:    1,
		InSSHHost:   newInput("如 root@192.168.1.10 或 ~/.ssh/config 主机别名", "", 42),
		InSSHPort:   newInput("22", "22", 12),
		InSSHKey:    newInput("留空使用默认 SSH Agent / ~/.ssh 密钥", "", 42),
		UseSudo:     true,
		FlushHeader: true,
		InFilePath:  newInput("./nftables.conf", defaultFile, 44),
	}
	m.syncFocus()
	return m
}

func (m *ConnectModal) maxRows() int {
	switch m.Tab {
	case ConnTabSSH:
		return 6 // Tab, Host, Port, Key, Sudo, Submit
	case ConnTabLocal:
		return 3 // Tab, Sudo, Submit
	case ConnTabSandbox:
		return 3 // Tab, Mode, Submit
	default:
		return 5 // Tab, OpMode, FilePath, FlushHeader, Submit
	}
}

func (m *ConnectModal) syncFocus() {
	m.InSSHHost.Blur()
	m.InSSHPort.Blur()
	m.InSSHKey.Blur()
	m.InFilePath.Blur()

	switch m.Tab {
	case ConnTabSSH:
		switch m.FocusRow {
		case 1:
			m.InSSHHost.Focus()
		case 2:
			m.InSSHPort.Focus()
		case 3:
			m.InSSHKey.Focus()
		}
	case ConnTabFile:
		if m.FocusRow == 2 {
			m.InFilePath.Focus()
		}
	}
}

func (m *ConnectModal) Update(msg tea.KeyMsg) (*ConnectAction, bool, tea.Cmd) {
	key := msg.String()
	maxR := m.maxRows()

	switch key {
	case "esc":
		return nil, true, nil
	case "tab", "down":
		m.FocusRow = (m.FocusRow + 1) % maxR
		m.syncFocus()
		return nil, false, nil
	case "shift+tab", "up":
		m.FocusRow = (m.FocusRow - 1 + maxR) % maxR
		m.syncFocus()
		return nil, false, nil
	case "ctrl+s":
		act, err := m.submit()
		if err != nil {
			m.ErrMsg = err.Error()
			return nil, false, nil
		}
		return act, true, nil
	}

	if m.FocusRow == 0 {
		if key == "left" || key == "h" {
			m.Tab = ConnectTab((int(m.Tab) + 3) % 4)
			m.syncFocus()
			return nil, false, nil
		}
		if key == "right" || key == "l" || key == " " {
			m.Tab = ConnectTab((int(m.Tab) + 1) % 4)
			m.syncFocus()
			return nil, false, nil
		}
	}

	if m.FocusRow == maxR-1 && (key == "enter" || key == " ") {
		act, err := m.submit()
		if err != nil {
			m.ErrMsg = err.Error()
			return nil, false, nil
		}
		return act, true, nil
	}

	switch m.Tab {
	case ConnTabSSH:
		switch m.FocusRow {
		case 1:
			if key == "enter" {
				m.FocusRow = maxR - 1
				m.syncFocus()
				return nil, false, nil
			}
			var cmd tea.Cmd
			m.InSSHHost, cmd = m.InSSHHost.Update(msg)
			return nil, false, cmd
		case 2:
			var cmd tea.Cmd
			m.InSSHPort, cmd = m.InSSHPort.Update(msg)
			return nil, false, cmd
		case 3:
			var cmd tea.Cmd
			m.InSSHKey, cmd = m.InSSHKey.Update(msg)
			return nil, false, cmd
		case 4:
			if key == " " || key == "left" || key == "right" || key == "enter" {
				m.UseSudo = !m.UseSudo
				return nil, false, nil
			}
		}

	case ConnTabLocal:
		if m.FocusRow == 1 && (key == " " || key == "left" || key == "right") {
			m.UseSudo = !m.UseSudo
			return nil, false, nil
		}

	case ConnTabSandbox:
		if m.FocusRow == 1 && (key == " " || key == "left" || key == "right" || key == "h" || key == "l") {
			m.SandboxMode = 1 - m.SandboxMode
			return nil, false, nil
		}

	case ConnTabFile:
		switch m.FocusRow {
		case 1:
			if key == " " || key == "left" || key == "right" || key == "h" || key == "l" {
				m.FileOpMode = 1 - m.FileOpMode
				return nil, false, nil
			}
		case 2:
			if key == "enter" {
				act, err := m.submit()
				if err != nil {
					m.ErrMsg = err.Error()
					return nil, false, nil
				}
				return act, true, nil
			}
			var cmd tea.Cmd
			m.InFilePath, cmd = m.InFilePath.Update(msg)
			return nil, false, cmd
		case 3:
			if key == " " || key == "left" || key == "right" {
				m.FlushHeader = !m.FlushHeader
				return nil, false, nil
			}
		}
	}

	return nil, false, nil
}

func (m *ConnectModal) submit() (*ConnectAction, error) {
	switch m.Tab {
	case ConnTabSSH:
		host := strings.TrimSpace(m.InSSHHost.Value())
		if host == "" {
			return nil, fmt.Errorf("请填写 SSH 目标主机 (如 root@1.2.3.4 或 ssh config 别名)")
		}
		return &ConnectAction{
			Tab:     ConnTabSSH,
			SSHHost: host,
			SSHPort: strings.TrimSpace(m.InSSHPort.Value()),
			SSHKey:  strings.TrimSpace(m.InSSHKey.Value()),
			UseSudo: m.UseSudo,
		}, nil
	case ConnTabLocal:
		return &ConnectAction{
			Tab:     ConnTabLocal,
			UseSudo: m.UseSudo,
		}, nil
	case ConnTabSandbox:
		return &ConnectAction{
			Tab:          ConnTabSandbox,
			EmptySandbox: m.SandboxMode == 1,
		}, nil
	default:
		fp := strings.TrimSpace(m.InFilePath.Value())
		if fp == "" {
			return nil, fmt.Errorf("请填写文件路径")
		}
		return &ConnectAction{
			Tab:         ConnTabFile,
			FilePath:    fp,
			IsExport:    m.FileOpMode == 0,
			FlushHeader: m.FlushHeader,
		}, nil
	}
}

func (m *ConnectModal) View(lang string, maxW int) string {
	boxW := 78
	if maxW-6 < boxW {
		boxW = maxW - 6
	}
	var b strings.Builder
	b.WriteString(StyleTitle.Render(T(lang, "🔌 连接目标切换与脚本导入/导出", "🔌 Target Backend & File Import/Export")) + "\n")
	b.WriteString(StyleSubtle.Render(T(lang, "[Tab/↑↓] 移动  [←/→] 切换模式  [Ctrl+S / Enter] 执行  [Esc] 关闭", "[Tab/↑↓] Move  [←/→] Switch Mode  [Ctrl+S / Enter] Execute  [Esc] Close")) + "\n\n")

	row := func(idx int, lCN, lEN, content string) {
		cur := "  "
		st := StyleSubtle
		if m.FocusRow == idx {
			cur = StyleAccentBold.Render("▸ ")
			st = StyleAccentBold
		}
		b.WriteString(cur + st.Render(PadRight(T(lang, lCN, lEN), 16)) + " " + content + "\n")
	}

	tabLabels := []string{
		T(lang, "🟣 远程 SSH", "🟣 Remote SSH"),
		T(lang, "🟢 本机 Linux", "🟢 Local Linux"),
		T(lang, "🟡 离线沙盒", "🟡 Sandbox"),
		T(lang, "📄 导入/导出文件", "📄 File I/O"),
	}
	row(0, "连接/操作模式", "Mode", renderOptionChips(nil, tabLabels, int(m.Tab), m.FocusRow == 0))
	b.WriteString("\n")

	switch m.Tab {
	case ConnTabSSH:
		b.WriteString("  " + StyleSubtle.Render(T(lang, "跨平台直连：支持 macOS / Windows / Linux 通过系统 OpenSSH 管理远程服务器 (自动复用 ~/.ssh/config 与密钥代理)", "Manage remote Linux servers via OpenSSH (supports ~/.ssh/config & ssh-agent)")) + "\n\n")
		row(1, "SSH 主机地址", "SSH Host", m.InSSHHost.View())
		row(2, "SSH 端口", "SSH Port", m.InSSHPort.View())
		row(3, "私钥路径(可选)", "Identity Key", m.InSSHKey.View())
		sudoStr := "[ ] 直接执行 nft (当前为 root 用户)"
		if m.UseSudo {
			sudoStr = StyleCodePreview.Render("[✓] 使用 sudo -n nft (免密 sudo 权限)")
		}
		row(4, "提权方式", "Privilege", sudoStr)

	case ConnTabLocal:
		b.WriteString("  " + StyleSubtle.Render(T(lang, "直接读写本机 Linux 内核 nftables (需在 Linux 上运行且具备 root 或免密 sudo 权限)", "Directly manage local Linux kernel nftables")) + "\n\n")
		sudoStr := "[ ] 直接运行 nft (root)"
		if m.UseSudo {
			sudoStr = StyleCodePreview.Render("[✓] 使用 sudo -n nft")
		}
		row(1, "提权方式", "Privilege", sudoStr)

	case ConnTabSandbox:
		b.WriteString("  " + StyleSubtle.Render(T(lang, "在任意操作系统 (macOS / Windows / Linux) 离线可视化编排规则、模拟执行并一键复制命令或导出脚本", "Cross-platform offline firewall composer & stateful simulator")) + "\n\n")
		sbLabels := []string{
			T(lang, "加载完整实战演示规则集 (含 Web/黑名单/NAT)", "Load Rich Demo Ruleset"),
			T(lang, "初始化空白规则集 (从零开始编排)", "Empty Clean Ruleset"),
		}
		row(1, "沙盒初始状态", "Initial State", renderOptionChips(nil, sbLabels, m.SandboxMode, m.FocusRow == 1))

	case ConnTabFile:
		opLabels := []string{
			T(lang, "💾 导出当前规则集为 .nft 文件", "💾 Export current ruleset (.nft)"),
			T(lang, "📂 从本地加载 .nft 或 nft -j JSON 文件", "📂 Import .nft or JSON file"),
		}
		row(1, "文件操作", "Operation", renderOptionChips(nil, opLabels, m.FileOpMode, m.FocusRow == 1))
		row(2, "文件路径", "File Path", m.InFilePath.View())
		if m.FileOpMode == 0 {
			fl := "[ ] 不包含 flush ruleset 头部"
			if m.FlushHeader {
				fl = StyleCodePreview.Render("[✓] 顶部包含 flush ruleset (可直接用作 /etc/nftables.conf)")
			}
			row(3, "导出选项", "Flush Header", fl)
		} else {
			row(3, "支持格式", "Formats", StyleSubtle.Render("支持标准 /etc/nftables.conf 声明式文件及 `nft -j list ruleset` 输出"))
		}
	}

	maxR := m.maxRows()
	btn := lipgloss.NewStyle().Bold(true).Foreground(ColAccent)
	if m.FocusRow == maxR-1 {
		btn = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#4F46E5")).Padding(0, 2)
	}
	b.WriteString("\n  " + btn.Render(T(lang, "✓ [Enter / Ctrl+S] 立即执行", "✓ [Enter / Ctrl+S] Execute")) + "\n")
	if m.ErrMsg != "" {
		b.WriteString("\n" + StyleError.Render("⚠ "+m.ErrMsg) + "\n")
	}

	return StyleModalBox.Width(boxW).Render(b.String())
}

// RollbackModal renders a 30-second countdown deadman switch after applying risky firewall changes.
type RollbackModal struct {
	SecondsLeft int
	CancelFn    func() error
}

func (r *RollbackModal) View(lang string, maxW int) string {
	boxW := 66
	if maxW-6 < boxW {
		boxW = maxW - 6
	}
	var b strings.Builder
	b.WriteString(StyleWarning.Render(T(lang, "🛡️ 防失联自动回滚保护已激活！", "🛡️ Deadman Auto-Rollback Protection Active!")) + "\n\n")
	b.WriteString(T(lang,
		fmt.Sprintf("新防火墙规则已应用。如果您仍能看到此界面并正常按键，说明您的连接未被阻断！\n若未确认，系统将在 %d 秒后自动恢复旧规则集以防止服务器锁死。", r.SecondsLeft),
		fmt.Sprintf("New rules applied! Confirm below to keep changes, or old ruleset will auto-restore in %ds.", r.SecondsLeft),
	) + "\n\n")
	b.WriteString(StyleKeyHint.Render(T(lang, "[Y / Enter] 连接正常，确认永久保留新规则", "[Y / Enter] Keep Changes")) + "\n")
	b.WriteString(StyleSubtle.Render(T(lang, "(等待超时将由后台守护进程自动回滚至修改前快照)", "(Wait for timer expiry to auto-rollback)")))
	return StyleModalBox.Width(boxW).Render(b.String())
}

// RenderHelpModal renders the `?` full keyboard shortcut reference overlay.
func RenderHelpModal(lang string, maxW int) string {
	boxW := 82
	if maxW-6 < boxW {
		boxW = maxW - 6
	}
	var b strings.Builder
	b.WriteString(StyleTitle.Render(T(lang, "⌨️  lazynft 快捷键与操作指南 (按任意键或 Esc 关闭)", "⌨️  lazynft Keyboard Shortcuts (Press Esc or ? to close)")) + "\n\n")

	lines := [][2]string{
		{"1 / 2 / 3 / 4  (或 [ ])", T(lang, "切换顶部四大工作区: 规则浏览 / 快捷向导 / 待提交事务 / 全量脚本与速查", "Switch workspace tabs: Explorer / Wizards / Staged Queue / Script & Cheat Sheet")},
		{"Tab / h / l / ← / →", T(lang, "在左侧【表·链·集合树】与右侧【规则列表】之间切换焦点", "Switch focus between Left Tree and Right Rules/Elements Table")},
		{"j / k / ↑ / ↓", T(lang, "上下移动光标选择表、链、集合或具体规则", "Navigate up/down")},
		{"a", T(lang, "【最常用】在当前链打开可视化规则构建器 (或在当前集合批量添加 IP/端口)", "Open Visual Rule Builder (or Add Elements when a Set is selected)")},
		{"i  /  e (或 Enter)", T(lang, "i: 在当前规则前插入新规则   |   e / Enter: 可视化编辑替换当前规则", "i: Insert rule before selected   |   e / Enter: Edit selected rule")},
		{"n", T(lang, "打开【新建表 / 新建链 / 新建集合】零语法向导", "Create new Table, Chain, or Set wizard")},
		{"t  /  p", T(lang, "t: 快速切换规则 ACCEPT ↔ DROP   |   p: 切换当前挂载链默认策略 ACCEPT ↔ DROP", "t: Toggle rule accept/drop   |   p: Toggle chain policy accept/drop")},
		{"K / J (Shift+↑/↓)", T(lang, "上移 / 下移当前选中规则的执行顺序", "Move selected rule up / down")},
		{"d / x  /  F", T(lang, "d: 删除选中的规则/集合元素/表/链   |   F: 清空(flush)当前链或表中的所有规则", "d: Delete selected item   |   F: Flush chain/table")},
		{"/", T(lang, "按关键字、端口号、IP 或备注实时搜索过滤规则 (Esc 清除过滤)", "Live filter rules by port, IP, verdict, or comment")},
		{"y  /  Y", T(lang, "y: 复制当前规则的 shell 安全命令 (`sudo nft '...'`)   |   Y: 复制全量 `.nft` 脚本", "y: Copy shell-quoted nft CLI command   |   Y: Copy full .nft script")},
		{"u", T(lang, "撤销最近一条待提交变更 (Undo)", "Undo last staged transaction step")},
		{"c  /  S", T(lang, "c: 内核语法预检 Dry-Run (`nft -c`)   |   S: 原子提交所有待生效变更 (`nft -f -`)", "c: Dry-run check (`nft -c`)   |   S: Atomic Apply (`nft -f -`)")},
		{"C  /  w  /  r", T(lang, "C: 切换连接目标 (远程SSH / 本机 / 沙盒)   |   w: 导出 `.nft` 文件   |   r: 刷新重读", "C: Switch Backend (SSH/Local/Sandbox)   |   w: Export .nft   |   r: Reload")},
		{"L  /  q", T(lang, "L: 一键切换 中文 / English 界面   |   q: 安全退出", "L: Toggle Chinese / English UI   |   q: Quit")},
	}

	for _, kv := range lines {
		b.WriteString("  " + StyleKeyHint.Render(PadRight(kv[0], 22)) + " " + kv[1] + "\n")
	}
	return StyleModalBox.Width(boxW).Render(strings.TrimRight(b.String(), "\n"))
}
