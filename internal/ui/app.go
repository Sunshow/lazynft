package ui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/sunshow/lazynft/internal/backend"
	"github.com/sunshow/lazynft/internal/model"
	"github.com/sunshow/lazynft/internal/parser"
	"github.com/sunshow/lazynft/internal/util"
)

// Async Bubble Tea messages
type rulesetLoadedMsg struct {
	rs  *model.Ruleset
	err error
}

type dryRunResultMsg struct {
	err error
}

type applyResultMsg struct {
	newRS    *model.Ruleset
	cancelRB func() error
	rbSec    int
	err      error
}

type backendSwitchedMsg struct {
	be  backend.Backend
	rs  *model.Ruleset
	msg string
	err error
}

type rollbackTickMsg struct{}

// AppModel is the root Bubble Tea state machine for lazynft.
type AppModel struct {
	width  int
	height int
	lang   string // "cn" or "en"

	backend     backend.Backend
	baseRS      *model.Ruleset
	effectiveRS *model.Ruleset
	stagedOps   []model.StagedOp
	nextOpID    int
	busy        bool

	// Navigation tabs: 0=Explorer, 1=Wizards, 2=Staged, 3=Script & CheatSheet
	activeTab int

	// Tab 0: Explorer
	explorerFocus int // 0=Left Tree, 1=Right Rules/Set Table
	treeItems     []TreeItem
	treeCursor    int
	rightCursor   int
	filterActive  bool
	filterInput   textinput.Model
	filterQuery   string

	// Tab 1: Wizards
	wizards         []model.WizardSpec
	wizardCursor    int
	wizardPaneFocus int // 0=Wizard List, 1=Wizard Form
	wizardFieldIdx  int
	wizardInputs    []textinput.Model
	wizardOptIdx    []int
	wizardErr       string

	// Tab 2: Staged Transaction Queue
	stagedCursor int
	useRollback  bool
	dryRunStatus string
	dryRunIsErr  bool

	// Tab 3: Full Script & Cheat Sheet
	scriptSubMode int // 0=Full .nft Script, 1=Cheat Sheet
	scriptScroll  int
	cheatCursor   int

	// Modals
	ruleModal     *RuleBuilderModal
	objModal      *ObjectCreateModal
	elemModal     *SetElementModal
	connModal     *ConnectModal
	confirmModal  *ConfirmModal
	rollbackModal *RollbackModal
	showHelp      bool

	// Status bar toast
	statusMsg          string
	statusIsErr        bool
	quitConfirmPending bool
}

func NewAppModel(be backend.Backend, initialRS *model.Ruleset, startupMsg string, lang string) *AppModel {
	if lang != "en" {
		lang = "cn"
	}
	if initialRS == nil {
		initialRS = &model.Ruleset{Tables: []*model.Table{}}
	}
	fi := textinput.New()
	fi.Placeholder = "输入端口/IP/关键字..."
	fi.Width = 22
	fi.CharLimit = 64

	a := &AppModel{
		width:       110,
		height:      34,
		lang:        lang,
		backend:     be,
		baseRS:      initialRS.Clone(),
		wizards:     model.AllWizards(),
		filterInput: fi,
		useRollback: be.Kind() == backend.ModeSSH, // Default auto-rollback ON for SSH!
		statusMsg:   startupMsg,
	}
	a.recomputeEffective()
	// Select first chain automatically if available so rules show up right away
	for i, it := range a.treeItems {
		if it.Kind == TreeChain {
			a.treeCursor = i
			break
		}
	}
	a.loadWizardFields()
	return a
}

func (a *AppModel) Init() tea.Cmd {
	return nil
}

func (a *AppModel) recomputeEffective() {
	eff := a.baseRS.Clone()
	nh := StagedVirtualHandleMin
	for _, op := range a.stagedOps {
		for _, cmd := range op.Commands {
			_ = parser.ApplyCommandToRuleset(eff, cmd, &nh)
		}
	}
	a.effectiveRS = eff
	a.treeItems = buildTreeItems(eff)
	if a.treeCursor >= len(a.treeItems) {
		a.treeCursor = len(a.treeItems) - 1
	}
	if a.treeCursor < 0 {
		a.treeCursor = 0
	}
}

func (a *AppModel) selectedTreeItem() *TreeItem {
	if a.treeCursor >= 0 && a.treeCursor < len(a.treeItems) {
		return &a.treeItems[a.treeCursor]
	}
	return nil
}

func (a *AppModel) selectedTable() *model.Table {
	if it := a.selectedTreeItem(); it != nil {
		return it.Table
	}
	return nil
}

func (a *AppModel) selectedChain() *model.Chain {
	it := a.selectedTreeItem()
	if it == nil {
		return nil
	}
	if it.Kind == TreeChain {
		return it.Chain
	}
	if it.Kind == TreeTable && it.Table != nil && len(it.Table.Chains) > 0 {
		return it.Table.Chains[0]
	}
	return nil
}

func (a *AppModel) selectedSet() *model.Set {
	if it := a.selectedTreeItem(); it != nil && it.Kind == TreeSet {
		return it.Set
	}
	return nil
}

func (a *AppModel) toast(msg string, isErr bool) {
	a.statusMsg = msg
	a.statusIsErr = isErr
	a.quitConfirmPending = false
}

func (a *AppModel) stageOp(op model.StagedOp) {
	a.nextOpID++
	op.ID = a.nextOpID
	a.stagedOps = append(a.stagedOps, op)
	a.dryRunStatus = ""
	a.recomputeEffective()
	a.toast(T(a.lang,
		fmt.Sprintf("✓ 已加入待提交事务 (%d 项): %s — 按 [S] 提交生效 或 [u] 撤销", len(a.stagedOps), op.Summary("cn")),
		fmt.Sprintf("✓ Staged (%d ops): %s — Press [S] to Apply or [u] Undo", len(a.stagedOps), op.Summary("en")),
	), false)
}

func (a *AppModel) copyText(text, descCN, descEN string) {
	err := util.CopyToClipboard(text)
	if err != nil {
		a.toast(T(a.lang, "已输出剪贴板序列 (部分无界面终端需支持 OSC52): ", "Copied via OSC52: ")+TruncateWidth(text, 56), false)
		return
	}
	a.toast(T(a.lang, "📋 已复制到剪贴板: "+descCN, "📋 Copied to clipboard: "+descEN), false)
}

func tickRollbackSecond() tea.Cmd {
	return tea.Tick(time.Second, func(_ time.Time) tea.Msg {
		return rollbackTickMsg{}
	})
}

func (a *AppModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width = msg.Width
		a.height = msg.Height
		return a, nil

	case rollbackTickMsg:
		if a.rollbackModal != nil {
			a.rollbackModal.SecondsLeft--
			if a.rollbackModal.SecondsLeft <= 0 {
				a.rollbackModal = nil
				a.toast(T(a.lang, "⏱ 超时未确认，后台守护进程已自动触发旧防火墙规则回滚！正在重新加载...", "⏱ Timeout reached; deadman timer triggered rollback! Reloading..."), true)
				return a, a.cmdReloadRuleset()
			}
			return a, tickRollbackSecond()
		}
		return a, nil

	case rulesetLoadedMsg:
		a.busy = false
		if msg.err != nil {
			a.toast(T(a.lang, "刷新读取规则集失败: ", "Failed to load ruleset: ")+msg.err.Error(), true)
			return a, nil
		}
		a.baseRS = msg.rs
		a.recomputeEffective()
		a.toast(T(a.lang, "✓ 已刷新最新规则集", "✓ Ruleset reloaded"), false)
		return a, nil

	case dryRunResultMsg:
		a.busy = false
		if msg.err != nil {
			a.dryRunIsErr = true
			a.dryRunStatus = "✗ " + msg.err.Error()
			a.toast(T(a.lang, "✗ 语法预检未通过，请查看事务详情", "✗ Dry-run check failed"), true)
		} else {
			a.dryRunIsErr = false
			a.dryRunStatus = T(a.lang, "✓ 语法预检通过 (nft -c -f - 零错误，可放心按 [S] 原子提交！)", "✓ Dry-run syntax check passed (`nft -c -f -` OK)!")
			a.toast(a.dryRunStatus, false)
		}
		return a, nil

	case applyResultMsg:
		a.busy = false
		if msg.err != nil {
			a.dryRunIsErr = true
			a.dryRunStatus = "✗ " + msg.err.Error()
			a.toast(T(a.lang, "✗ 事务提交失败: ", "✗ Apply failed: ")+msg.err.Error(), true)
			return a, nil
		}
		a.stagedOps = nil
		a.dryRunStatus = ""
		if msg.newRS != nil {
			a.baseRS = msg.newRS
		}
		a.recomputeEffective()

		if msg.rbSec > 0 && msg.cancelRB != nil {
			a.rollbackModal = &RollbackModal{
				SecondsLeft: msg.rbSec,
				CancelFn:    msg.cancelRB,
			}
			return a, tickRollbackSecond()
		}
		a.toast(T(a.lang, "🎉 原子事务已成功应用并生效！", "🎉 Atomic transaction applied successfully!"), false)
		return a, nil

	case backendSwitchedMsg:
		a.busy = false
		if msg.err != nil {
			a.toast(msg.err.Error(), true)
			return a, nil
		}
		a.backend = msg.be
		a.baseRS = msg.rs
		a.stagedOps = nil
		a.useRollback = msg.be.Kind() == backend.ModeSSH
		a.treeCursor = 0
		a.rightCursor = 0
		a.recomputeEffective()
		for i, it := range a.treeItems {
			if it.Kind == TreeChain {
				a.treeCursor = i
				break
			}
		}
		a.toast("✓ "+msg.msg, false)
		return a, nil

	case tea.KeyMsg:
		return a.handleKey(msg)
	}

	return a, nil
}

func (a *AppModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	// Always allow Ctrl+C emergency exit
	if key == "ctrl+c" {
		return a, tea.Quit
	}

	// 1. Rollback Confirmation Modal has highest priority
	if a.rollbackModal != nil {
		if key == "y" || key == "Y" || key == "enter" {
			cancelFn := a.rollbackModal.CancelFn
			a.rollbackModal = nil
			if cancelFn != nil {
				_ = cancelFn()
			}
			a.toast(T(a.lang, "✓ 已确认连接正常，防失联自动回滚定时器已取消，新规则永久生效！", "✓ Confirmed! Auto-rollback cancelled; new rules kept."), false)
		}
		return a, nil
	}

	// 2. Help overlay
	if a.showHelp {
		a.showHelp = false
		return a, nil
	}

	// 3. Destructive Confirmation Modal
	if a.confirmModal != nil {
		if key == "y" || key == "Y" || key == "enter" {
			op := a.confirmModal.PendingOp
			a.confirmModal = nil
			a.stageOp(op)
		} else if key == "n" || key == "N" || key == "esc" {
			a.confirmModal = nil
			a.toast(T(a.lang, "已取消操作", "Cancelled"), false)
		}
		return a, nil
	}

	// 4. Visual Rule Builder Modal
	if a.ruleModal != nil {
		op, copyCLI, closeModal, cmd := a.ruleModal.Update(msg)
		if copyCLI != "" {
			a.copyText(copyCLI, copyCLI, copyCLI)
		}
		if op != nil {
			a.stageOp(*op)
		}
		if closeModal {
			a.ruleModal = nil
		}
		return a, cmd
	}

	// 5. Object Create Modal (Table / Chain / Set)
	if a.objModal != nil {
		op, closeModal, cmd := a.objModal.Update(msg)
		if op != nil {
			a.stageOp(*op)
		}
		if closeModal {
			a.objModal = nil
		}
		return a, cmd
	}

	// 6. Set Element Add Modal
	if a.elemModal != nil {
		op, closeModal, cmd := a.elemModal.Update(msg)
		if op != nil {
			a.stageOp(*op)
		}
		if closeModal {
			a.elemModal = nil
		}
		return a, cmd
	}

	// 7. Backend Connection / File I/O Modal
	if a.connModal != nil {
		act, closeModal, cmd := a.connModal.Update(msg)
		if closeModal {
			a.connModal = nil
		}
		if act != nil {
			return a, a.executeConnectAction(*act)
		}
		return a, cmd
	}

	// 8. Inline Rule Search Filter Input
	if a.filterActive {
		switch key {
		case "esc":
			a.filterActive = false
			a.filterQuery = ""
			a.filterInput.SetValue("")
			a.filterInput.Blur()
			return a, nil
		case "enter":
			a.filterActive = false
			a.filterQuery = strings.TrimSpace(a.filterInput.Value())
			a.filterInput.Blur()
			a.rightCursor = 0
			return a, nil
		default:
			var cmd tea.Cmd
			a.filterInput, cmd = a.filterInput.Update(msg)
			a.filterQuery = strings.TrimSpace(a.filterInput.Value())
			a.rightCursor = 0
			return a, cmd
		}
	}

	// 9. Wizard Form text input capture when focused on right pane in Tab 1
	if a.activeTab == 1 && a.wizardPaneFocus == 1 {
		if handled, cmd := a.handleWizardFormKey(msg); handled {
			return a, cmd
		}
	}

	// 10. Global Shortcuts (work across all tabs)
	switch key {
	case "q":
		if len(a.stagedOps) > 0 && !a.quitConfirmPending {
			a.quitConfirmPending = true
			a.statusMsg = T(a.lang,
				fmt.Sprintf("⚠ 当前还有 %d 项未提交变更！再按一次 [q] 放弃并退出，或按 [S] 提交生效", len(a.stagedOps)),
				fmt.Sprintf("⚠ You have %d uncommitted staged ops! Press [q] again to quit, or [S] to apply", len(a.stagedOps)),
			)
			a.statusIsErr = true
			return a, nil
		}
		return a, tea.Quit

	case "?":
		a.showHelp = true
		return a, nil

	case "L":
		if a.lang == "cn" {
			a.lang = "en"
			a.toast("Switched UI language to English (Press [L] for 中文)", false)
		} else {
			a.lang = "cn"
			a.toast("已切换为中文界面 (按 [L] 可切换 English)", false)
		}
		return a, nil

	case "1":
		a.activeTab = 0
		return a, nil
	case "2":
		a.activeTab = 1
		return a, nil
	case "3":
		a.activeTab = 2
		return a, nil
	case "4":
		a.activeTab = 3
		return a, nil
	case "[":
		a.activeTab = (a.activeTab + 3) % 4
		return a, nil
	case "]":
		a.activeTab = (a.activeTab + 1) % 4
		return a, nil

	case "C":
		defTab := ConnTabSSH
		if a.backend.Kind() == backend.ModeLocal {
			defTab = ConnTabLocal
		}
		a.connModal = NewConnectModal(defTab, "./nftables.conf")
		return a, nil

	case "w":
		a.connModal = NewConnectModal(ConnTabFile, "./nftables.conf")
		return a, nil

	case "r":
		a.busy = true
		a.toast(T(a.lang, "正在重新加载规则集...", "Reloading ruleset..."), false)
		return a, a.cmdReloadRuleset()

	case "u":
		if len(a.stagedOps) == 0 {
			a.toast(T(a.lang, "没有可撤销的待提交操作", "Nothing to undo"), false)
			return a, nil
		}
		last := a.stagedOps[len(a.stagedOps)-1]
		a.stagedOps = a.stagedOps[:len(a.stagedOps)-1]
		a.recomputeEffective()
		a.toast(T(a.lang, "↩ 已撤销: "+last.Summary("cn"), "↩ Undid: "+last.Summary("en")), false)
		return a, nil

	case "c":
		if len(a.stagedOps) == 0 {
			a.toast(T(a.lang, "待提交队列为空，无需语法预检", "Queue is empty; nothing to dry-run"), false)
			return a, nil
		}
		a.busy = true
		a.toast(T(a.lang, "正在执行语法预检 (nft -c -f -)...", "Running dry-run check (`nft -c -f -`)..."), false)
		return a, a.cmdDryRun()

	case "S":
		if len(a.stagedOps) == 0 {
			a.activeTab = 2
			a.toast(T(a.lang, "当前无待提交变更", "No pending changes to apply"), false)
			return a, nil
		}
		if a.activeTab != 2 && a.backend.Kind() != backend.ModeSandbox {
			// Switch to Staged Queue tab first on real/SSH targets so user sees the exact atomic transaction before committing
			a.activeTab = 2
			a.toast(T(a.lang, "请核对下方原子事务列表，再次按 [S] 或 [Enter] 立即提交生效！", "Review atomic transaction below, press [S] or [Enter] to apply!"), false)
			return a, nil
		}
		return a, a.triggerApply()

	case "Y":
		script := a.effectiveRS.RenderDeclarativeScript(true)
		a.copyText(script, "全量 /etc/nftables.conf 声明式脚本", "Full /etc/nftables.conf script")
		return a, nil
	}

	// 11. Tab-specific keybindings
	switch a.activeTab {
	case 0:
		return a.handleExplorerKey(msg)
	case 1:
		return a.handleWizardsListKey(msg)
	case 2:
		return a.handleStagedKey(msg)
	case 3:
		return a.handleScriptKey(msg)
	}
	return a, nil
}

func (a *AppModel) handleExplorerKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	switch key {
	case "esc":
		if a.filterQuery != "" {
			a.filterQuery = ""
			a.filterInput.SetValue("")
			a.rightCursor = 0
			a.toast(T(a.lang, "已清除搜索过滤", "Cleared filter"), false)
		}
		return a, nil

	case "/":
		a.filterActive = true
		a.filterInput.Focus()
		return a, nil

	case "tab", "left", "right", "h", "l":
		if key == "left" || key == "h" {
			a.explorerFocus = 0
		} else if key == "right" || key == "l" {
			a.explorerFocus = 1
		} else {
			a.explorerFocus = 1 - a.explorerFocus
		}
		return a, nil

	case "up", "k":
		if a.explorerFocus == 0 {
			if a.treeCursor > 0 {
				a.treeCursor--
				a.rightCursor = 0
			}
		} else {
			if a.rightCursor > 0 {
				a.rightCursor--
			}
		}
		return a, nil

	case "down", "j":
		if a.explorerFocus == 0 {
			if a.treeCursor < len(a.treeItems)-1 {
				a.treeCursor++
				a.rightCursor = 0
			}
		} else {
			if s := a.selectedSet(); s != nil {
				if a.rightCursor < len(s.Elements)-1 {
					a.rightCursor++
				}
			} else if c := a.selectedChain(); c != nil {
				rules := a.visibleRules(c)
				if a.rightCursor < len(rules)-1 {
					a.rightCursor++
				}
			}
		}
		return a, nil

	case "n":
		tbl := a.selectedTable()
		kind := ObjChain
		if tbl == nil {
			kind = ObjTable
		} else if a.selectedSet() != nil {
			kind = ObjSet
		}
		a.objModal = NewObjectCreateModal(kind, tbl)
		return a, nil

	case "a":
		if s := a.selectedSet(); s != nil {
			a.elemModal = NewSetElementModal(s)
			return a, nil
		}
		c := a.selectedChain()
		tbl := a.selectedTable()
		if c == nil || tbl == nil {
			a.objModal = NewObjectCreateModal(ObjTable, tbl)
			return a, nil
		}
		a.ruleModal = NewRuleBuilderModal(RuleModeAppend, tbl, c, nil, 0)
		return a, nil

	case "i":
		c := a.selectedChain()
		tbl := a.selectedTable()
		if c == nil || tbl == nil {
			return a, nil
		}
		rules := a.visibleRules(c)
		refH := 0
		mode := RuleModeInsertTop
		if len(rules) > 0 && a.rightCursor >= 0 && a.rightCursor < len(rules) {
			refH = rules[a.rightCursor].Handle
			if refH > 0 && refH < StagedVirtualHandleMin {
				mode = RuleModeInsertBefore
			}
		}
		a.ruleModal = NewRuleBuilderModal(mode, tbl, c, nil, refH)
		return a, nil

	case "e", "enter":
		if a.explorerFocus == 0 && key == "enter" {
			a.explorerFocus = 1
			return a, nil
		}
		if s := a.selectedSet(); s != nil {
			a.elemModal = NewSetElementModal(s)
			return a, nil
		}
		c := a.selectedChain()
		tbl := a.selectedTable()
		if c == nil || tbl == nil {
			return a, nil
		}
		rules := a.visibleRules(c)
		if len(rules) == 0 || a.rightCursor < 0 || a.rightCursor >= len(rules) {
			a.ruleModal = NewRuleBuilderModal(RuleModeAppend, tbl, c, nil, 0)
			return a, nil
		}
		sel := rules[a.rightCursor]
		if sel.Handle >= StagedVirtualHandleMin {
			a.toast(T(a.lang, "该规则尚在待提交队列中 — 可按 [u] 撤销后重新添加，或先按 [S] 提交获取内核 Handle", "Rule is staged — press [u] to undo or [S] to commit first"), false)
			return a, nil
		}
		a.ruleModal = NewRuleBuilderModal(RuleModeEdit, tbl, c, sel, sel.Handle)
		return a, nil

	case "t":
		// Quick toggle selected rule ACCEPT <-> DROP
		c := a.selectedChain()
		tbl := a.selectedTable()
		if c == nil || tbl == nil {
			return a, nil
		}
		rules := a.visibleRules(c)
		if len(rules) == 0 || a.rightCursor < 0 || a.rightCursor >= len(rules) {
			return a, nil
		}
		sel := rules[a.rightCursor]
		if sel.Handle >= StagedVirtualHandleMin {
			a.toast(T(a.lang, "请先按 [S] 提交新增规则后再切换动作 (或按 [u] 撤销)", "Commit staged rule with [S] first (or [u] undo)"), false)
			return a, nil
		}
		if sel.IsRawOnly {
			a.toast(T(a.lang, "原生自定义表达式规则不支持快捷切换动作", "Raw expression rule cannot be quick-toggled"), true)
			return a, nil
		}
		clone := *sel
		if clone.Verdict == model.VerdictAccept {
			clone.Verdict = model.VerdictDrop
		} else {
			clone.Verdict = model.VerdictAccept
		}
		cmd := clone.RenderAddCommand("replace", 0, tbl)
		a.stageOp(model.StagedOp{
			Kind:      model.OpReplaceRule,
			SummaryCN: fmt.Sprintf("切换规则 #%d 动作为 %s", sel.Handle, strings.ToUpper(string(clone.Verdict))),
			SummaryEN: fmt.Sprintf("Toggle rule #%d verdict to %s", sel.Handle, strings.ToUpper(string(clone.Verdict))),
			Commands:  []string{cmd},
		})
		return a, nil

	case "p":
		// Toggle base chain default policy ACCEPT <-> DROP
		c := a.selectedChain()
		if c == nil || !c.IsBaseChain() || c.Type != model.ChainTypeFilter {
			a.toast(T(a.lang, "仅 filter 类型基础挂载链支持切换默认策略 (ACCEPT / DROP)", "Only base filter chains have ACCEPT/DROP default policies"), true)
			return a, nil
		}
		nextPol := model.PolicyDrop
		if c.Policy == model.PolicyDrop {
			nextPol = model.PolicyAccept
		}
		clone := *c
		clone.Policy = nextPol
		cmd := clone.RenderAddChainCommand()
		op := model.StagedOp{
			Kind:      model.OpEditChain,
			SummaryCN: fmt.Sprintf("切换链 %s %s %s 默认策略为 %s", c.Family, c.Table, c.Name, strings.ToUpper(string(nextPol))),
			SummaryEN: fmt.Sprintf("Set %s %s %s default policy to %s", c.Family, c.Table, c.Name, strings.ToUpper(string(nextPol))),
			Commands:  []string{cmd},
		}
		if nextPol == model.PolicyDrop && c.Hook == model.HookInput {
			op.RiskWarning = "高危警告: 入站链默认策略将切为 DROP！请务必确认当前链已放行 SSH 端口及 ct state { established, related }！"
			a.confirmModal = &ConfirmModal{
				Title:     T(a.lang, "确认将入站链默认策略切换为 DROP？", "Switch Input Chain Default Policy to DROP?"),
				Body:      T(a.lang, "切为 DROP 后，未命中放行规则的所有入站连接都将被丢弃。请确保 SSH 端口已在规则列表中放行！", "All unmatched inbound traffic will be dropped. Ensure SSH & established connections are allowed!"),
				PendingOp: op,
			}
			return a, nil
		}
		a.stageOp(op)
		return a, nil

	case "K", "J":
		// Move rule up (K) or down (J)
		c := a.selectedChain()
		tbl := a.selectedTable()
		if c == nil || tbl == nil {
			return a, nil
		}
		rules := a.visibleRules(c)
		if len(rules) < 2 || a.rightCursor < 0 || a.rightCursor >= len(rules) {
			return a, nil
		}
		idx := a.rightCursor
		cur := rules[idx]
		if cur.Handle >= StagedVirtualHandleMin {
			a.toast(T(a.lang, "请先按 [S] 提交新增规则获取 Handle 后再调整顺序", "Commit pending rules with [S] before reordering"), false)
			return a, nil
		}
		if key == "K" && idx > 0 {
			prev := rules[idx-1]
			if prev.Handle >= StagedVirtualHandleMin {
				a.toast(T(a.lang, "相邻规则尚未提交，请先按 [S] 提交", "Adjacent rule is uncommitted; press [S] first"), false)
				return a, nil
			}
			insCmd := fmt.Sprintf("insert rule %s %s %s position %d %s", cur.Family, cur.Table, cur.Chain, prev.Handle, cur.RenderRuleExpr(tbl))
			delCmd := cur.RenderDeleteCommand()
			a.rightCursor--
			a.stageOp(model.StagedOp{
				Kind:      model.OpInsertRule,
				SummaryCN: fmt.Sprintf("上移规则 #%d 至 #%d 之前", cur.Handle, prev.Handle),
				SummaryEN: fmt.Sprintf("Move rule #%d up before #%d", cur.Handle, prev.Handle),
				Commands:  []string{insCmd, delCmd},
			})
		} else if key == "J" && idx < len(rules)-1 {
			next := rules[idx+1]
			if next.Handle >= StagedVirtualHandleMin {
				a.toast(T(a.lang, "相邻规则尚未提交，请先按 [S] 提交", "Adjacent rule is uncommitted; press [S] first"), false)
				return a, nil
			}
			addCmd := fmt.Sprintf("add rule %s %s %s position %d %s", cur.Family, cur.Table, cur.Chain, next.Handle, cur.RenderRuleExpr(tbl))
			delCmd := cur.RenderDeleteCommand()
			a.rightCursor++
			a.stageOp(model.StagedOp{
				Kind:      model.OpAddRule,
				SummaryCN: fmt.Sprintf("下移规则 #%d 至 #%d 之后", cur.Handle, next.Handle),
				SummaryEN: fmt.Sprintf("Move rule #%d down after #%d", cur.Handle, next.Handle),
				Commands:  []string{addCmd, delCmd},
			})
		}
		return a, nil

	case "d", "x", "backspace":
		return a.handleExplorerDelete()

	case "F":
		it := a.selectedTreeItem()
		if it == nil {
			return a, nil
		}
		if it.Kind == TreeChain && it.Chain != nil {
			c := it.Chain
			a.confirmModal = &ConfirmModal{
				Title: T(a.lang, fmt.Sprintf("确认清空链 [%s %s %s] 中的全部规则？", c.Family, c.Table, c.Name), "Flush all rules in chain?"),
				Body:  T(a.lang, "该操作将移除此链下的所有规则（保留链本身结构）。", "Removes all rules in this chain while keeping the chain."),
				PendingOp: model.StagedOp{
					Kind:      model.OpFlushChain,
					SummaryCN: fmt.Sprintf("清空链 %s %s %s 全部规则", c.Family, c.Table, c.Name),
					SummaryEN: fmt.Sprintf("Flush chain %s %s %s", c.Family, c.Table, c.Name),
					Commands:  []string{fmt.Sprintf("flush chain %s %s %s", c.Family, c.Table, c.Name)},
				},
			}
		} else if it.Table != nil {
			t := it.Table
			a.confirmModal = &ConfirmModal{
				Title: T(a.lang, fmt.Sprintf("确认清空表 [%s %s] 下所有链的规则？", t.Family, t.Name), "Flush entire table?"),
				Body:  T(a.lang, "将清空该表内所有链中的规则。", "Flushes all rules across every chain in this table."),
				PendingOp: model.StagedOp{
					Kind:      model.OpFlushTable,
					SummaryCN: fmt.Sprintf("清空表 %s %s", t.Family, t.Name),
					SummaryEN: fmt.Sprintf("Flush table %s %s", t.Family, t.Name),
					Commands:  []string{fmt.Sprintf("flush table %s %s", t.Family, t.Name)},
				},
			}
		}
		return a, nil

	case "y":
		a.copySelectedExplorerCLI()
		return a, nil
	}

	return a, nil
}

func (a *AppModel) handleExplorerDelete() (tea.Model, tea.Cmd) {
	it := a.selectedTreeItem()
	if it == nil {
		return a, nil
	}

	// If right pane is focused (or cursor on Chain/Set with items and right pane active)
	if a.explorerFocus == 1 {
		if s := a.selectedSet(); s != nil {
			if len(s.Elements) == 0 || a.rightCursor < 0 || a.rightCursor >= len(s.Elements) {
				return a, nil
			}
			el := s.Elements[a.rightCursor]
			cmd := fmt.Sprintf("delete element %s %s %s { %s }", s.Family, s.Table, s.Name, el.Value)
			a.stageOp(model.StagedOp{
				Kind:      model.OpDelElement,
				SummaryCN: fmt.Sprintf("从集合 @%s 移除元素 %s", s.Name, el.Value),
				SummaryEN: fmt.Sprintf("Remove %s from @%s", el.Value, s.Name),
				Commands:  []string{cmd},
			})
			return a, nil
		}

		if c := a.selectedChain(); c != nil {
			rules := a.visibleRules(c)
			if len(rules) == 0 || a.rightCursor < 0 || a.rightCursor >= len(rules) {
				return a, nil
			}
			r := rules[a.rightCursor]
			if r.Handle >= StagedVirtualHandleMin {
				// Remove corresponding pending rule command from stagedOps directly!
				expr := r.RenderRuleExpr(a.selectedTable())
				if a.removePendingCommandContaining(expr) {
					a.recomputeEffective()
					a.toast(T(a.lang, "↩ 已从待提交队列撤回该新增规则", "↩ Removed uncommitted rule from staged queue"), false)
				} else {
					a.toast(T(a.lang, "可按 [u] 撤销最近的待提交操作", "Press [u] to undo recent staged operation"), false)
				}
				return a, nil
			}
			a.stageOp(model.StagedOp{
				Kind:      model.OpDeleteRule,
				SummaryCN: fmt.Sprintf("删除规则 %s %s %s #%d (%s)", r.Family, r.Table, r.Chain, r.Handle, r.Comment),
				SummaryEN: fmt.Sprintf("Delete rule %s %s %s handle %d", r.Family, r.Table, r.Chain, r.Handle),
				Commands:  []string{r.RenderDeleteCommand()},
			})
			return a, nil
		}
	}

	// Left Tree Deletion (Table / Chain / Set)
	switch it.Kind {
	case TreeTable:
		t := it.Table
		a.confirmModal = &ConfirmModal{
			Title: T(a.lang, fmt.Sprintf("确认删除整张表 [%s %s]？", t.Family, t.Name), fmt.Sprintf("Delete entire table [%s %s]?", t.Family, t.Name)),
			Body:  T(a.lang, "将连同删除该表下的所有链、规则与集合！", "Deletes the table along with all its chains, rules, and sets!"),
			PendingOp: model.StagedOp{
				Kind:      model.OpDeleteTable,
				SummaryCN: fmt.Sprintf("删除表 %s %s", t.Family, t.Name),
				SummaryEN: fmt.Sprintf("Delete table %s %s", t.Family, t.Name),
				Commands:  []string{fmt.Sprintf("delete table %s %s", t.Family, t.Name)},
			},
		}
	case TreeChain:
		c := it.Chain
		a.confirmModal = &ConfirmModal{
			Title: T(a.lang, fmt.Sprintf("确认删除链 [%s %s ▸ %s]？", c.Family, c.Table, c.Name), fmt.Sprintf("Delete chain [%s]?", c.Name)),
			Body:  T(a.lang, "将先清空该链中的规则并删除此链。", "Flushes and deletes this chain."),
			PendingOp: model.StagedOp{
				Kind:      model.OpDeleteChain,
				SummaryCN: fmt.Sprintf("删除链 %s %s %s", c.Family, c.Table, c.Name),
				SummaryEN: fmt.Sprintf("Delete chain %s %s %s", c.Family, c.Table, c.Name),
				Commands: []string{
					fmt.Sprintf("flush chain %s %s %s", c.Family, c.Table, c.Name),
					fmt.Sprintf("delete chain %s %s %s", c.Family, c.Table, c.Name),
				},
			},
		}
	case TreeSet:
		s := it.Set
		a.confirmModal = &ConfirmModal{
			Title: T(a.lang, fmt.Sprintf("确认删除集合 [@%s]？", s.Name), fmt.Sprintf("Delete set [@%s]?", s.Name)),
			Body:  T(a.lang, "删除前请确保没有正在引用该 @集合 的规则。", "Ensure no active rules reference this set before deleting."),
			PendingOp: model.StagedOp{
				Kind:      model.OpDeleteSet,
				SummaryCN: fmt.Sprintf("删除集合 %s %s @%s", s.Family, s.Table, s.Name),
				SummaryEN: fmt.Sprintf("Delete set %s %s @%s", s.Family, s.Table, s.Name),
				Commands:  []string{fmt.Sprintf("delete set %s %s %s", s.Family, s.Table, s.Name)},
			},
		}
	}
	return a, nil
}

func (a *AppModel) removePendingCommandContaining(expr string) bool {
	for oi := len(a.stagedOps) - 1; oi >= 0; oi-- {
		op := &a.stagedOps[oi]
		for ci := len(op.Commands) - 1; ci >= 0; ci-- {
			if strings.Contains(op.Commands[ci], expr) {
				op.Commands = append(op.Commands[:ci], op.Commands[ci+1:]...)
				if len(op.Commands) == 0 {
					a.stagedOps = append(a.stagedOps[:oi], a.stagedOps[oi+1:]...)
				}
				return true
			}
		}
	}
	return false
}

func (a *AppModel) copySelectedExplorerCLI() {
	useSudo := a.backend.UseSudo()
	if s := a.selectedSet(); s != nil {
		if a.explorerFocus == 1 && len(s.Elements) > 0 && a.rightCursor >= 0 && a.rightCursor < len(s.Elements) {
			el := s.Elements[a.rightCursor]
			cli := model.ShellQuoteNFT(fmt.Sprintf("add element %s %s %s { %s }", s.Family, s.Table, s.Name, el.Value), useSudo)
			a.copyText(cli, cli, cli)
			return
		}
		cli := model.ShellQuoteNFT(s.RenderAddSetCommand(), useSudo)
		a.copyText(cli, cli, cli)
		return
	}
	if c := a.selectedChain(); c != nil {
		rules := a.visibleRules(c)
		if len(rules) > 0 && a.rightCursor >= 0 && a.rightCursor < len(rules) {
			r := rules[a.rightCursor]
			cli := model.ShellQuoteNFT(r.RenderAddCommand("add", 0, a.selectedTable()), useSudo)
			a.copyText(cli, cli, cli)
			return
		}
		cli := model.ShellQuoteNFT(c.RenderAddChainCommand(), useSudo)
		a.copyText(cli, cli, cli)
		return
	}
	if t := a.selectedTable(); t != nil {
		cli := model.ShellQuoteNFT(fmt.Sprintf("add table %s %s", t.Family, t.Name), useSudo)
		a.copyText(cli, cli, cli)
	}
}

func (a *AppModel) handleWizardsListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "up", "k":
		if a.wizardCursor > 0 {
			a.wizardCursor--
			a.loadWizardFields()
		}
	case "down", "j":
		if a.wizardCursor < len(a.wizards)-1 {
			a.wizardCursor++
			a.loadWizardFields()
		}
	case "enter", "right", "l", "tab":
		a.wizardPaneFocus = 1
		a.wizardFieldIdx = 0
		a.syncWizardFocus()
	}
	return a, nil
}

func (a *AppModel) handleWizardFormKey(msg tea.KeyMsg) (bool, tea.Cmd) {
	key := msg.String()
	w := a.wizards[a.wizardCursor]
	totalRows := len(w.Fields) + 1 // +1 for submit button

	switch key {
	case "esc":
		a.wizardPaneFocus = 0
		a.syncWizardFocus()
		return true, nil
	case "tab", "down":
		a.wizardFieldIdx = (a.wizardFieldIdx + 1) % totalRows
		a.syncWizardFocus()
		return true, nil
	case "shift+tab", "up":
		a.wizardFieldIdx = (a.wizardFieldIdx - 1 + totalRows) % totalRows
		a.syncWizardFocus()
		return true, nil
	case "ctrl+y":
		op, err := model.BuildWizardCommands(w.ID, a.currentWizardValues(), a.effectiveRS)
		if err != nil {
			a.wizardErr = err.Error()
			return true, nil
		}
		var lines []string
		for _, c := range op.Commands {
			lines = append(lines, model.ShellQuoteNFT(c, a.backend.UseSudo()))
		}
		a.copyText(strings.Join(lines, "\n"), op.Summary("cn"), op.Summary("en"))
		return true, nil
	case "ctrl+s":
		op, err := model.BuildWizardCommands(w.ID, a.currentWizardValues(), a.effectiveRS)
		if err != nil {
			a.wizardErr = err.Error()
			return true, nil
		}
		a.wizardErr = ""
		a.wizardPaneFocus = 0
		a.syncWizardFocus()
		a.stageOp(op)
		return true, nil
	}

	if a.wizardFieldIdx == len(w.Fields) {
		if key == "enter" || key == " " {
			op, err := model.BuildWizardCommands(w.ID, a.currentWizardValues(), a.effectiveRS)
			if err != nil {
				a.wizardErr = err.Error()
				return true, nil
			}
			a.wizardErr = ""
			a.wizardPaneFocus = 0
			a.syncWizardFocus()
			a.stageOp(op)
			return true, nil
		}
		if key == "left" || key == "h" {
			a.wizardPaneFocus = 0
			a.syncWizardFocus()
			return true, nil
		}
		return false, nil
	}

	f := w.Fields[a.wizardFieldIdx]
	if len(f.Options) > 0 {
		if key == "left" || key == "h" {
			a.wizardOptIdx[a.wizardFieldIdx] = (a.wizardOptIdx[a.wizardFieldIdx] - 1 + len(f.Options)) % len(f.Options)
			return true, nil
		}
		if key == "right" || key == "l" || key == " " {
			a.wizardOptIdx[a.wizardFieldIdx] = (a.wizardOptIdx[a.wizardFieldIdx] + 1) % len(f.Options)
			return true, nil
		}
		if key == "enter" {
			a.wizardFieldIdx = (a.wizardFieldIdx + 1) % totalRows
			a.syncWizardFocus()
			return true, nil
		}
		return false, nil
	}

	// Free text field
	if key == "enter" {
		a.wizardFieldIdx = (a.wizardFieldIdx + 1) % totalRows
		a.syncWizardFocus()
		return true, nil
	}
	var cmd tea.Cmd
	a.wizardInputs[a.wizardFieldIdx], cmd = a.wizardInputs[a.wizardFieldIdx].Update(msg)
	a.wizardErr = ""
	return true, cmd
}

func (a *AppModel) handleStagedKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "up", "k":
		if a.stagedCursor > 0 {
			a.stagedCursor--
		}
	case "down", "j":
		if a.stagedCursor < len(a.stagedOps)-1 {
			a.stagedCursor++
		}
	case "R":
		if a.backend.SupportsRollback() {
			a.useRollback = !a.useRollback
			st := "已关闭"
			if a.useRollback {
				st = "已开启 (30秒未确认自动回滚)"
			}
			a.toast("防失联回滚保护: "+st, false)
		}
	case "d", "x":
		if len(a.stagedOps) > 0 && a.stagedCursor >= 0 && a.stagedCursor < len(a.stagedOps) {
			rm := a.stagedOps[a.stagedCursor]
			a.stagedOps = append(a.stagedOps[:a.stagedCursor], a.stagedOps[a.stagedCursor+1:]...)
			a.recomputeEffective()
			a.toast(T(a.lang, "已移除待提交项: "+rm.Summary("cn"), "Removed staged op: "+rm.Summary("en")), false)
		}
	case "X":
		if len(a.stagedOps) > 0 {
			a.stagedOps = nil
			a.dryRunStatus = ""
			a.recomputeEffective()
			a.toast(T(a.lang, "已清空全部待提交队列", "Cleared all staged operations"), false)
		}
	case "y":
		cmds := a.allStagedCommands()
		if len(cmds) > 0 {
			var lines []string
			for _, c := range cmds {
				lines = append(lines, model.ShellQuoteNFT(c, a.backend.UseSudo()))
			}
			a.copyText(strings.Join(lines, "\n"), "全部待提交命令", "All staged CLI commands")
		}
	case "enter":
		if len(a.stagedOps) > 0 {
			return a, a.triggerApply()
		}
	}
	return a, nil
}

func (a *AppModel) handleScriptKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "tab", "m", "left", "right", "h", "l":
		a.scriptSubMode = 1 - a.scriptSubMode
	case "up", "k":
		if a.scriptSubMode == 0 {
			if a.scriptScroll > 0 {
				a.scriptScroll--
			}
		} else if a.cheatCursor > 0 {
			a.cheatCursor--
		}
	case "down", "j":
		if a.scriptSubMode == 0 {
			a.scriptScroll++
		} else if a.cheatCursor < len(AllCheatSheetEntries())-1 {
			a.cheatCursor++
		}
	case "pgup":
		if a.scriptSubMode == 0 {
			a.scriptScroll -= 10
			if a.scriptScroll < 0 {
				a.scriptScroll = 0
			}
		}
	case "pgdown":
		if a.scriptSubMode == 0 {
			a.scriptScroll += 10
		}
	case "y", "enter":
		if a.scriptSubMode == 0 {
			script := a.effectiveRS.RenderDeclarativeScript(true)
			a.copyText(script, "全量 /etc/nftables.conf 脚本", "Full /etc/nftables.conf script")
		} else {
			entries := AllCheatSheetEntries()
			if a.cheatCursor >= 0 && a.cheatCursor < len(entries) {
				cmd := entries[a.cheatCursor].NFTCmd
				a.copyText(cmd, cmd, cmd)
			}
		}
	}
	return a, nil
}

func (a *AppModel) cmdReloadRuleset() tea.Cmd {
	be := a.backend
	return func() tea.Msg {
		rs, err := be.LoadRuleset(context.Background())
		return rulesetLoadedMsg{rs: rs, err: err}
	}
}

func (a *AppModel) cmdDryRun() tea.Cmd {
	be := a.backend
	cmds := a.allStagedCommands()
	return func() tea.Msg {
		err := be.ValidateCommands(context.Background(), cmds)
		return dryRunResultMsg{err: err}
	}
}

func (a *AppModel) triggerApply() tea.Cmd {
	cmds := a.allStagedCommands()
	if len(cmds) == 0 {
		return nil
	}
	a.busy = true
	be := a.backend
	useRB := a.useRollback && be.SupportsRollback()
	a.toast(T(a.lang, "正在执行原子事务提交 (nft -f -)...", "Applying atomic transaction (`nft -f -`)..."), false)

	return func() tea.Msg {
		ctx := context.Background()
		var cancelFn func() error
		rbSec := 0
		var err error
		if useRB {
			rbSec = 30
			cancelFn, err = be.ApplyWithRollback(ctx, cmds, rbSec)
		} else {
			err = be.ApplyCommands(ctx, cmds)
		}
		if err != nil {
			return applyResultMsg{err: err}
		}
		newRS, _ := be.LoadRuleset(ctx)
		return applyResultMsg{newRS: newRS, cancelRB: cancelFn, rbSec: rbSec}
	}
}

func (a *AppModel) executeConnectAction(act ConnectAction) tea.Cmd {
	if act.Tab == ConnTabFile && act.IsExport {
		script := a.effectiveRS.RenderDeclarativeScript(act.FlushHeader)
		if err := os.WriteFile(act.FilePath, []byte(script), 0644); err != nil {
			a.toast(T(a.lang, "导出保存失败: ", "Export failed: ")+err.Error(), true)
		} else {
			a.toast(T(a.lang, "💾 已成功导出规则脚本至: "+act.FilePath, "💾 Saved ruleset script to: "+act.FilePath), false)
		}
		return nil
	}

	a.busy = true
	a.toast(T(a.lang, "正在切换目标后端...", "Connecting to target backend..."), false)
	lang := a.lang

	return func() tea.Msg {
		ctx := context.Background()
		switch act.Tab {
		case ConnTabSSH:
			sb := backend.NewSSHBackend(act.SSHHost, act.SSHPort, act.SSHKey, act.UseSudo)
			rs, err := sb.LoadRuleset(ctx)
			if err != nil {
				return backendSwitchedMsg{err: fmt.Errorf("SSH 连接失败 (%s): %w", act.SSHHost, err)}
			}
			return backendSwitchedMsg{be: sb, rs: rs, msg: T(lang, "已连接远程主机 "+sb.Label(), "Connected to "+sb.Label())}

		case ConnTabLocal:
			nftBin := backend.FindLocalNFTBinary()
			if nftBin == "" {
				return backendSwitchedMsg{err: fmt.Errorf("当前系统未检测到本机 nft 命令（仅 Linux 内核包含 nftables；macOS/Windows 请使用 SSH 远程或沙盒模式）")}
			}
			lb := backend.NewLocalBackend(nftBin, act.UseSudo)
			rs, err := lb.LoadRuleset(ctx)
			if err != nil {
				return backendSwitchedMsg{err: fmt.Errorf("读取本机 nftables 失败 (请确认 root/免密 sudo 权限): %w", err)}
			}
			return backendSwitchedMsg{be: lb, rs: rs, msg: T(lang, "已切换至本机 Linux 内核 nftables", "Connected to local Linux nftables")}

		case ConnTabSandbox:
			var initRS *model.Ruleset
			msg := T(lang, "已切换至沙盒演示规则集", "Loaded Sandbox demo ruleset")
			if act.EmptySandbox {
				initRS = &model.Ruleset{Version: "sandbox", Tables: []*model.Table{}}
				msg = T(lang, "已初始化空白沙盒画布", "Initialized clean empty Sandbox")
			} else {
				initRS = model.NewDemoRuleset()
			}
			sb := backend.NewSandboxBackend(initRS, "")
			rs, _ := sb.LoadRuleset(ctx)
			return backendSwitchedMsg{be: sb, rs: rs, msg: msg}

		default:
			sb, err := backend.NewSandboxFromFile(act.FilePath)
			if err != nil {
				return backendSwitchedMsg{err: err}
			}
			rs, _ := sb.LoadRuleset(ctx)
			return backendSwitchedMsg{be: sb, rs: rs, msg: T(lang, "已从文件加载规则集: "+act.FilePath, "Loaded ruleset from "+act.FilePath)}
		}
	}
}

func (a *AppModel) View() string {
	if a.width < 50 || a.height < 14 {
		return "终端窗口过小，请放大窗口至至少 80x20 / Terminal too small (min 80x20)"
	}

	header := a.renderHeader()
	footer := a.renderFooter()

	// Header is 2 lines, Footer is 2 lines
	bodyH := a.height - 4
	if bodyH < 10 {
		bodyH = 10
	}

	// If any modal is active, center it cleanly inside the body area!
	if modalStr := a.activeModalView(); modalStr != "" {
		placed := lipgloss.Place(a.width, bodyH, lipgloss.Center, lipgloss.Center, modalStr)
		return lipgloss.JoinVertical(lipgloss.Left, header, placed, footer)
	}

	var body string
	switch a.activeTab {
	case 0:
		body = a.renderExplorerView(a.width, bodyH)
	case 1:
		body = a.renderWizardsView(a.width, bodyH)
	case 2:
		body = a.renderStagedView(a.width, bodyH)
	case 3:
		body = a.renderScriptAndCheatView(a.width, bodyH)
	}

	return lipgloss.JoinVertical(lipgloss.Left, header, body, footer)
}

func (a *AppModel) activeModalView() string {
	if a.rollbackModal != nil {
		return a.rollbackModal.View(a.lang, a.width)
	}
	if a.showHelp {
		return RenderHelpModal(a.lang, a.width)
	}
	if a.confirmModal != nil {
		return a.confirmModal.View(a.lang, a.width)
	}
	if a.ruleModal != nil {
		return a.ruleModal.View(a.lang, a.width)
	}
	if a.objModal != nil {
		return a.objModal.View(a.lang, a.width)
	}
	if a.elemModal != nil {
		return a.elemModal.View(a.lang, a.width)
	}
	if a.connModal != nil {
		return a.connModal.View(a.lang, a.width)
	}
	return ""
}

func (a *AppModel) renderHeader() string {
	logo := StyleAppLogo.Render("🛡 LAZYNFT")

	var modeBadge string
	switch a.backend.Kind() {
	case backend.ModeLocal:
		modeBadge = StyleModeLocal.Render("● " + a.backend.Label())
	case backend.ModeSSH:
		modeBadge = StyleModeSSH.Render("● " + a.backend.Label())
	default:
		modeBadge = StyleModeSandbox.Render("● " + a.backend.Label())
	}

	var stageBadge string
	if len(a.stagedOps) > 0 {
		stageBadge = StylePendingBadge.Render(fmt.Sprintf(T(a.lang, "⚡ %d 待提交 ([S]生效/[u]撤销)", "⚡ %d Staged ([S]Apply)"), len(a.stagedOps)))
	} else {
		stageBadge = StyleCleanBadge.Render(T(a.lang, "✓ 已同步", "✓ Clean"))
	}

	langHint := StyleSubtle.Render(T(a.lang, "[C]目标 [w]导出 [L]EN [?]帮助", "[C]Target [w]Export [L]中文 [?]Help"))
	topLine := logo + " " + modeBadge + " " + stageBadge
	gap := a.width - lipgloss.Width(topLine) - lipgloss.Width(langHint) - 1
	var line1 string
	if gap >= 1 {
		line1 = topLine + strings.Repeat(" ", gap) + langHint
	} else {
		line1 = ClampANSILine(topLine, a.width)
	}

	// Workspace Tab Bar
	tabTitles := []string{
		T(a.lang, "1 规则浏览与构建", "1 Explorer"),
		T(a.lang, "2 快捷场景向导", "2 Wizards"),
		fmt.Sprintf(T(a.lang, "3 待提交事务(%d)", "3 Staged(%d)"), len(a.stagedOps)),
		T(a.lang, "4 全量脚本与速查", "4 Script & Cheat"),
	}
	var renderedTabs []string
	for i, tt := range tabTitles {
		if i == a.activeTab {
			renderedTabs = append(renderedTabs, StyleTabActive.Render("▸ "+tt))
		} else {
			renderedTabs = append(renderedTabs, StyleTabInactive.Render("  "+tt))
		}
	}
	line2 := ClampANSILine(strings.Join(renderedTabs, " "), a.width)
	return line1 + "\n" + line2
}

func (a *AppModel) renderFooter() string {
	var hints string
	switch a.activeTab {
	case 0:
		hints = T(a.lang,
			"[a]添加规则/元素 [i]前插 [e]编辑 [n]新建表·链·集合 [t]切动作 [p]链策略 [J/K]移序 [d]删除 [/]搜索 [y]复制命令 [S]提交",
			"[a]Add [i]Insert [e]Edit [n]New Table/Chain/Set [t]Toggle [p]Policy [J/K]Move [d]Del [/]Filter [y]Copy [S]Apply",
		)
	case 1:
		hints = T(a.lang,
			"[↑/↓]选择场景  [Enter/→]进入参数表单  [←/→]切换选项  [Ctrl+S]一键生成规则  [Ctrl+Y]复制全部命令  [Esc]返回列表",
			"[↑/↓]Select Scenario  [Enter/→]Configure  [Ctrl+S]Stage Commands  [Ctrl+Y]Copy CLI  [Esc]Back",
		)
	case 2:
		hints = T(a.lang,
			"[c]内核语法预检(nft -c)  [S/Enter]原子提交生效(nft -f -)  [R]防失联自动回滚开关  [d/u]撤销单项  [X]清空  [y]复制",
			"[c]Dry-Run(`nft -c`)  [S/Enter]Atomic Apply(`nft -f -`)  [R]Auto-Rollback  [d/u]Undo  [X]Clear  [y]Copy",
		)
	case 3:
		hints = T(a.lang,
			"[Tab/m]切换【全量配置脚本 ↔ iptables对照速查手册】  [↑/↓/PgUp/PgDn]滚动浏览  [y]复制命令或脚本  [w]导出保存文件",
			"[Tab/m]Switch Script ↔ Cheat Sheet  [↑/↓/PgUp/PgDn]Scroll  [y]Copy  [w]Export .nft File",
		)
	}
	hintLine := StyleKeyHint.Render(TruncateWidth(hints, a.width-2))

	toast := a.statusMsg
	if a.busy {
		toast = "⏳ " + toast
	}
	toastStyle := StyleSubtle
	if a.statusIsErr {
		toastStyle = StyleError
	} else if strings.HasPrefix(toast, "✓") || strings.HasPrefix(toast, "🎉") || strings.HasPrefix(toast, "📋") || strings.HasPrefix(toast, "💾") {
		toastStyle = StyleCodePreview
	}
	toastLine := toastStyle.Render(TruncateWidth(toast, a.width-2))
	return hintLine + "\n" + toastLine
}
