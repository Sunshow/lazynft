package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/sunshow/lazynft/internal/model"
)

// RuleModalMode specifies whether the Visual Rule Builder is appending, inserting, or editing an existing rule.
type RuleModalMode int

const (
	RuleModeAppend RuleModalMode = iota
	RuleModeInsertTop
	RuleModeInsertBefore
	RuleModeEdit
)

var (
	ruleProtoOptions   = []string{"", "tcp", "udp", "tcp+udp", "icmp", "icmpv6", "icmp+icmpv6"}
	ruleCTOptions      = []string{"", "new", "established,related", "invalid"}
	ruleVerdictOptions = []model.Verdict{
		model.VerdictAccept,
		model.VerdictDrop,
		model.VerdictReject,
		model.VerdictDNAT,
		model.VerdictSNAT,
		model.VerdictMasquerade,
		model.VerdictRedirect,
		model.VerdictJump,
		model.VerdictReturn,
		model.VerdictNone,
	}
)

// RuleBuilderModal provides a zero-syntax interactive form for building or editing any nftables rule,
// complete with real-time live `nft` CLI preview and validation.
type RuleBuilderModal struct {
	Mode       RuleModalMode
	Family     model.Family
	TableName  string
	ChainName  string
	TableRef   *model.Table
	RefHandle  int // Existing rule handle for insert-before or replace

	FocusIdx int // 0..numFields

	// Selector indices & toggles
	PosIdx      int // 0=append, 1=insert top, 2=insert before current (when creating)
	ProtoIdx    int
	CTIdx       int
	VerdictIdx  int
	HasCounter  bool
	LogEnabled  bool

	// Text inputs
	InDstPorts  textinput.Model
	InSrcAddr   textinput.Model
	InDstAddr   textinput.Model
	InSrcPorts  textinput.Model
	InInIface   textinput.Model
	InOutIface  textinput.Model
	InRateLimit textinput.Model
	InExtraArg  textinput.Model // NATTarget (IP:Port), JumpTarget (Chain), or RejectWith
	InComment   textinput.Model

	ErrMsg string
}

const (
	rfPos = iota
	rfProto
	rfDstPorts
	rfSrcAddr
	rfDstAddr
	rfInIface
	rfOutIface
	rfSrcPorts
	rfCTState
	rfRateLimit
	rfCounterLog
	rfVerdict
	rfExtraArg
	rfComment
	rfSubmitBtn
	rfTotalFields
)

func newInput(placeholder, val string, width int) textinput.Model {
	ti := textinput.New()
	ti.Placeholder = placeholder
	ti.SetValue(val)
	ti.CharLimit = 128
	ti.Width = width
	return ti
}

func NewRuleBuilderModal(mode RuleModalMode, tbl *model.Table, chain *model.Chain, existing *model.Rule, refHandle int) *RuleBuilderModal {
	m := &RuleBuilderModal{
		Mode:       mode,
		Family:     chain.Family,
		TableName:  chain.Table,
		ChainName:  chain.Name,
		TableRef:   tbl,
		RefHandle:  refHandle,
		FocusIdx:   rfProto,
		ProtoIdx:   1, // Default TCP for fast port rules
		VerdictIdx: 0, // Default ACCEPT
		HasCounter: true,
	}

	switch mode {
	case RuleModeAppend:
		m.PosIdx = 0
	case RuleModeInsertTop:
		m.PosIdx = 1
	case RuleModeInsertBefore:
		m.PosIdx = 2
	case RuleModeEdit:
		m.PosIdx = 0
	}

	// Default chain-aware smart preset! If user opens Rule Builder on a NAT prerouting chain, default to DNAT; on postrouting, MASQUERADE!
	if existing == nil && chain.Type == model.ChainTypeNAT {
		if chain.Hook == model.HookPrerouting {
			m.VerdictIdx = indexOfVerdict(model.VerdictDNAT)
		} else if chain.Hook == model.HookPostrouting {
			m.VerdictIdx = indexOfVerdict(model.VerdictMasquerade)
			m.ProtoIdx = 0
		}
	}

	m.InDstPorts = newInput("如 80, 443 或 8000-8010 或 22", "", 38)
	m.InSrcAddr = newInput("留空不限，或如 10.0.0.0/8, @blacklist, != 192.168.1.0/24", "", 38)
	m.InDstAddr = newInput("留空不限，或如 192.168.1.10", "", 38)
	m.InInIface = newInput("留空不限，或如 eth0, lo, wg0", "", 38)
	m.InOutIface = newInput("留空不限，或如 eth0", "", 38)
	m.InSrcPorts = newInput("留空不限 (通常无需限制源端口)", "", 38)
	m.InRateLimit = newInput("留空不限速，或如 10/second, 6/minute burst 10", "", 38)
	m.InExtraArg = newInput("DNAT目标如 192.168.1.20:80 / Jump子链名", "", 38)
	m.InComment = newInput("如 Allow HTTPS traffic", "", 38)

	if existing != nil {
		m.HasCounter = existing.HasCounter
		m.LogEnabled = existing.LogEnabled
		m.InDstPorts.SetValue(existing.DstPorts)
		m.InSrcAddr.SetValue(existing.SrcAddr)
		m.InDstAddr.SetValue(existing.DstAddr)
		m.InInIface.SetValue(existing.InIfaces)
		m.InOutIface.SetValue(existing.OutIfaces)
		m.InSrcPorts.SetValue(existing.SrcPorts)
		m.InRateLimit.SetValue(existing.RateLimit)
		m.InComment.SetValue(existing.Comment)

		pLow := strings.ToLower(existing.Protocol)
		m.ProtoIdx = 0
		for i, opt := range ruleProtoOptions {
			if opt == pLow {
				m.ProtoIdx = i
				break
			}
		}

		ctJoined := strings.Join(existing.CTStates, ",")
		for i, opt := range ruleCTOptions {
			if opt == ctJoined {
				m.CTIdx = i
				break
			}
		}

		m.VerdictIdx = indexOfVerdict(existing.Verdict)
		if existing.NATTarget != "" {
			m.InExtraArg.SetValue(existing.NATTarget)
		} else if existing.JumpTarget != "" {
			m.InExtraArg.SetValue(existing.JumpTarget)
		} else if existing.RejectWith != "" {
			m.InExtraArg.SetValue(existing.RejectWith)
		}
	}

	m.syncFocus()
	return m
}

func indexOfVerdict(v model.Verdict) int {
	for i, opt := range ruleVerdictOptions {
		if opt == v {
			return i
		}
	}
	return 0
}

func (m *RuleBuilderModal) needsExtraField() bool {
	v := ruleVerdictOptions[m.VerdictIdx]
	return v == model.VerdictDNAT || v == model.VerdictSNAT || v == model.VerdictRedirect ||
		v == model.VerdictJump || v == model.VerdictGoto || v == model.VerdictReject
}

func (m *RuleBuilderModal) syncFocus() {
	inputs := []*textinput.Model{
		&m.InDstPorts, &m.InSrcAddr, &m.InDstAddr, &m.InInIface,
		&m.InOutIface, &m.InSrcPorts, &m.InRateLimit, &m.InExtraArg, &m.InComment,
	}
	for _, in := range inputs {
		in.Blur()
	}
	switch m.FocusIdx {
	case rfDstPorts:
		m.InDstPorts.Focus()
	case rfSrcAddr:
		m.InSrcAddr.Focus()
	case rfDstAddr:
		m.InDstAddr.Focus()
	case rfInIface:
		m.InInIface.Focus()
	case rfOutIface:
		m.InOutIface.Focus()
	case rfSrcPorts:
		m.InSrcPorts.Focus()
	case rfRateLimit:
		m.InRateLimit.Focus()
	case rfExtraArg:
		m.InExtraArg.Focus()
	case rfComment:
		m.InComment.Focus()
	}
}

func (m *RuleBuilderModal) stepFocus(delta int) {
	for {
		m.FocusIdx = (m.FocusIdx + delta + rfTotalFields) % rfTotalFields
		if m.FocusIdx == rfPos && m.Mode == RuleModeEdit {
			continue
		}
		if m.FocusIdx == rfExtraArg && !m.needsExtraField() {
			continue
		}
		break
	}
	m.syncFocus()
}

// BuildRule constructs the current model.Rule from form state.
func (m *RuleBuilderModal) BuildRule() *model.Rule {
	v := ruleVerdictOptions[m.VerdictIdx]
	r := &model.Rule{
		Family:     m.Family,
		Table:      m.TableName,
		Chain:      m.ChainName,
		Protocol:   ruleProtoOptions[m.ProtoIdx],
		DstPorts:   strings.TrimSpace(m.InDstPorts.Value()),
		SrcPorts:   strings.TrimSpace(m.InSrcPorts.Value()),
		SrcAddr:    strings.TrimSpace(m.InSrcAddr.Value()),
		DstAddr:    strings.TrimSpace(m.InDstAddr.Value()),
		InIfaces:   strings.TrimSpace(m.InInIface.Value()),
		OutIfaces:  strings.TrimSpace(m.InOutIface.Value()),
		RateLimit:  strings.TrimSpace(m.InRateLimit.Value()),
		HasCounter: m.HasCounter,
		LogEnabled: m.LogEnabled,
		Verdict:    v,
		Comment:    strings.TrimSpace(m.InComment.Value()),
	}
	if m.Mode == RuleModeEdit {
		r.Handle = m.RefHandle
	}
	if ct := ruleCTOptions[m.CTIdx]; ct != "" {
		r.CTStates = strings.Split(ct, ",")
	}
	extra := strings.TrimSpace(m.InExtraArg.Value())
	switch v {
	case model.VerdictDNAT, model.VerdictSNAT, model.VerdictRedirect:
		r.NATTarget = extra
	case model.VerdictJump, model.VerdictGoto:
		r.JumpTarget = extra
	case model.VerdictReject:
		r.RejectWith = extra
	}
	return r
}

// PreviewRawCommand returns the exact live `nft` command string for the current modal settings.
func (m *RuleBuilderModal) PreviewRawCommand() string {
	r := m.BuildRule()
	if m.Mode == RuleModeEdit {
		return r.RenderAddCommand("replace", 0, m.TableRef)
	}
	switch m.PosIdx {
	case 1:
		return r.RenderAddCommand("insert", 0, m.TableRef)
	case 2:
		if m.RefHandle > 0 && m.RefHandle < StagedVirtualHandleMin {
			return r.RenderAddCommand("insert", m.RefHandle, m.TableRef)
		}
		return r.RenderAddCommand("insert", 0, m.TableRef)
	default:
		return r.RenderAddCommand("add", 0, m.TableRef)
	}
}

// Update handles keyboard events inside the RuleBuilderModal.
// Returns (submittedOp *model.StagedOp, copyCmd string, closeModal bool, cmd tea.Cmd).
func (m *RuleBuilderModal) Update(msg tea.KeyMsg) (*model.StagedOp, string, bool, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		return nil, "", true, nil
	case "tab", "down":
		m.stepFocus(1)
		return nil, "", false, nil
	case "shift+tab", "up":
		m.stepFocus(-1)
		return nil, "", false, nil
	case "ctrl+y":
		return nil, model.ShellQuoteNFT(m.PreviewRawCommand(), true), false, nil
	case "ctrl+s":
		op, err := m.buildStagedOp()
		if err != nil {
			m.ErrMsg = err.Error()
			return nil, "", false, nil
		}
		return op, "", true, nil
	}

	// Selector / toggle fields
	switch m.FocusIdx {
	case rfPos:
		maxPos := 2
		if m.RefHandle > 0 && m.RefHandle < StagedVirtualHandleMin {
			maxPos = 3
		}
		if key == "left" || key == "h" {
			m.PosIdx = (m.PosIdx - 1 + maxPos) % maxPos
			return nil, "", false, nil
		}
		if key == "right" || key == "l" || key == " " {
			m.PosIdx = (m.PosIdx + 1) % maxPos
			return nil, "", false, nil
		}
	case rfProto:
		if key == "left" || key == "h" {
			m.ProtoIdx = (m.ProtoIdx - 1 + len(ruleProtoOptions)) % len(ruleProtoOptions)
			return nil, "", false, nil
		}
		if key == "right" || key == "l" || key == " " {
			m.ProtoIdx = (m.ProtoIdx + 1) % len(ruleProtoOptions)
			return nil, "", false, nil
		}
	case rfCTState:
		if key == "left" || key == "h" {
			m.CTIdx = (m.CTIdx - 1 + len(ruleCTOptions)) % len(ruleCTOptions)
			return nil, "", false, nil
		}
		if key == "right" || key == "l" || key == " " {
			m.CTIdx = (m.CTIdx + 1) % len(ruleCTOptions)
			return nil, "", false, nil
		}
	case rfCounterLog:
		if key == " " || key == "c" || key == "left" || key == "right" {
			if key == "l" {
				m.LogEnabled = !m.LogEnabled
			} else {
				m.HasCounter = !m.HasCounter
			}
			return nil, "", false, nil
		}
		if key == "g" {
			m.LogEnabled = !m.LogEnabled
			return nil, "", false, nil
		}
	case rfVerdict:
		if key == "left" || key == "h" {
			m.VerdictIdx = (m.VerdictIdx - 1 + len(ruleVerdictOptions)) % len(ruleVerdictOptions)
			return nil, "", false, nil
		}
		if key == "right" || key == "l" || key == " " {
			m.VerdictIdx = (m.VerdictIdx + 1) % len(ruleVerdictOptions)
			return nil, "", false, nil
		}
	case rfSubmitBtn:
		if key == "enter" || key == " " {
			op, err := m.buildStagedOp()
			if err != nil {
				m.ErrMsg = err.Error()
				return nil, "", false, nil
			}
			return op, "", true, nil
		}
	}

	// If Enter pressed on any input field, advance or submit on Comment
	if key == "enter" {
		if m.FocusIdx == rfComment {
			op, err := m.buildStagedOp()
			if err != nil {
				m.ErrMsg = err.Error()
				return nil, "", false, nil
			}
			return op, "", true, nil
		}
		m.stepFocus(1)
		return nil, "", false, nil
	}

	// Forward keystrokes to active textinput
	var cmd tea.Cmd
	switch m.FocusIdx {
	case rfDstPorts:
		m.InDstPorts, cmd = m.InDstPorts.Update(msg)
	case rfSrcAddr:
		m.InSrcAddr, cmd = m.InSrcAddr.Update(msg)
	case rfDstAddr:
		m.InDstAddr, cmd = m.InDstAddr.Update(msg)
	case rfInIface:
		m.InInIface, cmd = m.InInIface.Update(msg)
	case rfOutIface:
		m.InOutIface, cmd = m.InOutIface.Update(msg)
	case rfSrcPorts:
		m.InSrcPorts, cmd = m.InSrcPorts.Update(msg)
	case rfRateLimit:
		m.InRateLimit, cmd = m.InRateLimit.Update(msg)
	case rfExtraArg:
		m.InExtraArg, cmd = m.InExtraArg.Update(msg)
	case rfComment:
		m.InComment, cmd = m.InComment.Update(msg)
	}
	m.ErrMsg = ""
	return nil, "", false, cmd
}

func (m *RuleBuilderModal) buildStagedOp() (*model.StagedOp, error) {
	r := m.BuildRule()
	if err := r.Validate(); err != nil {
		return nil, err
	}
	rawCmd := m.PreviewRawCommand()
	kind := model.OpAddRule
	verbCN := "添加规则"
	verbEN := "Add rule"
	if m.Mode == RuleModeEdit {
		kind = model.OpReplaceRule
		verbCN = fmt.Sprintf("替换规则 #%d", m.RefHandle)
		verbEN = fmt.Sprintf("Replace rule #%d", m.RefHandle)
	} else if m.PosIdx > 0 {
		kind = model.OpInsertRule
		verbCN = "插入规则"
		verbEN = "Insert rule"
	}
	return &model.StagedOp{
		Kind:      kind,
		SummaryCN: fmt.Sprintf("%s [%s %s %s]: %s", verbCN, m.Family, m.TableName, m.ChainName, r.ExplainHuman("cn")),
		SummaryEN: fmt.Sprintf("%s [%s %s %s]: %s", verbEN, m.Family, m.TableName, m.ChainName, r.ExplainHuman("en")),
		Commands:  []string{rawCmd},
	}, nil
}

func renderOptionChips(options []string, labels []string, active int, focused bool) string {
	var parts []string
	for i, lbl := range labels {
		if i == active {
			st := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#0284C7")).Padding(0, 1)
			if !focused {
				st = lipgloss.NewStyle().Bold(true).Foreground(ColAccent).Underline(true)
			}
			parts = append(parts, st.Render(lbl))
		} else {
			parts = append(parts, StyleSubtle.Render(lbl))
		}
	}
	_ = options
	return strings.Join(parts, " ")
}

func (m *RuleBuilderModal) View(lang string, maxW int) string {
	boxW := 86
	if maxW-6 < boxW {
		boxW = maxW - 6
	}
	if boxW < 54 {
		boxW = 54
	}

	var b strings.Builder
	title := T(lang,
		fmt.Sprintf("✨ 可视化规则构建器 — %s %s ▸ %s", m.Family, m.TableName, m.ChainName),
		fmt.Sprintf("✨ Visual Rule Builder — %s %s ▸ %s", m.Family, m.TableName, m.ChainName),
	)
	if m.Mode == RuleModeEdit {
		title += fmt.Sprintf(" (Handle #%d)", m.RefHandle)
	}
	b.WriteString(StyleTitle.Render(title) + "\n")
	b.WriteString(StyleSubtle.Render(T(lang,
		"提示: [Tab/↑↓] 切换字段  [←/→/Space] 切换选项  [Ctrl+S] 确认加入事务  [Ctrl+Y] 直接复制命令  [Esc] 取消",
		"Hint: [Tab/↑↓] Move  [←/→/Space] Cycle  [Ctrl+S] Stage Rule  [Ctrl+Y] Copy CLI  [Esc] Cancel",
	)) + "\n\n")

	row := func(idx int, labelCN, labelEN, content string) {
		cursor := "  "
		lblStyle := StyleSubtle
		if m.FocusIdx == idx {
			cursor = StyleAccentBold.Render("▸ ")
			lblStyle = StyleAccentBold
		}
		lbl := PadRight(T(lang, labelCN, labelEN), 16)
		b.WriteString(cursor + lblStyle.Render(lbl) + " " + content + "\n")
	}

	if m.Mode != RuleModeEdit {
		posLabels := []string{
			T(lang, "末尾追加 (add)", "Append (add)"),
			T(lang, "置顶插入 (insert)", "Insert at Top"),
		}
		if m.RefHandle > 0 && m.RefHandle < StagedVirtualHandleMin {
			posLabels = append(posLabels, fmt.Sprintf(T(lang, "插在 #%d 之前", "Before #%d"), m.RefHandle))
		}
		row(rfPos, "插入位置", "Position", renderOptionChips(nil, posLabels, m.PosIdx, m.FocusIdx == rfPos))
	}

	protoLabels := []string{
		T(lang, "不限(Any)", "Any"), "TCP", "UDP", "TCP+UDP", "ICMP(v4)", "ICMPv6", "Ping双栈",
	}
	row(rfProto, "传输协议", "Protocol", renderOptionChips(ruleProtoOptions, protoLabels, m.ProtoIdx, m.FocusIdx == rfProto))
	row(rfDstPorts, "目标端口", "Dest Port(s)", m.InDstPorts.View()+"  "+StyleSubtle.Render("(22/80,443/8000-8010)"))
	row(rfSrcAddr, "源 IP / 集合", "Source IP/Set", m.InSrcAddr.View())
	row(rfDstAddr, "目标 IP(可选)", "Dest IP", m.InDstAddr.View())
	row(rfInIface, "入口网卡(iif)", "In Interface", m.InInIface.View())
	row(rfOutIface, "出口网卡(oif)", "Out Interface", m.InOutIface.View())
	row(rfSrcPorts, "源端口(可选)", "Source Port", m.InSrcPorts.View())

	ctLabels := []string{
		T(lang, "不限(Any)", "Any"),
		T(lang, "新建(new)", "new"),
		T(lang, "已建立(est,rel)", "established,related"),
		T(lang, "无效包(invalid)", "invalid"),
	}
	row(rfCTState, "连接状态(ct)", "CT State", renderOptionChips(ruleCTOptions, ctLabels, m.CTIdx, m.FocusIdx == rfCTState))
	row(rfRateLimit, "限速(limit)", "Rate Limit", m.InRateLimit.View())

	cntBox := "[ ] counter"
	if m.HasCounter {
		cntBox = StyleCodePreview.Render("[✓] counter (流量统计)")
	}
	logBox := "[ ] log"
	if m.LogEnabled {
		logBox = StyleWarning.Render("[✓] log (内核日志)")
	}
	row(rfCounterLog, "计数与日志", "Counter & Log", cntBox+"   "+logBox+" "+StyleSubtle.Render("([Space]计数 / [g]日志)"))

	verdictLabels := []string{"ACCEPT", "DROP", "REJECT", "DNAT", "SNAT", "MASQ", "REDIRECT", "JUMP", "RETURN", "仅计数"}
	row(rfVerdict, "执行动作", "Action/Verdict", renderOptionChips(nil, verdictLabels, m.VerdictIdx, m.FocusIdx == rfVerdict))

	if m.needsExtraField() {
		v := ruleVerdictOptions[m.VerdictIdx]
		lblCN, lblEN := "附加参数", "Target Arg"
		switch v {
		case model.VerdictDNAT, model.VerdictSNAT:
			lblCN, lblEN = "转发目标(IP:端口)", "NAT To (IP:Port)"
		case model.VerdictRedirect:
			lblCN, lblEN = "重定向本机端口", "Redirect Port"
		case model.VerdictJump, model.VerdictGoto:
			lblCN, lblEN = "跳转目标子链名", "Target Chain"
		case model.VerdictReject:
			lblCN, lblEN = "拒绝回执(可选)", "Reject With"
		}
		row(rfExtraArg, lblCN, lblEN, m.InExtraArg.View())
	}

	row(rfComment, "规则备注", "Comment", m.InComment.View())

	// Submit button row
	btnStyle := lipgloss.NewStyle().Foreground(ColAccent).Bold(true)
	if m.FocusIdx == rfSubmitBtn {
		btnStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#16A34A")).Padding(0, 2)
	}
	b.WriteString("\n  " + btnStyle.Render(T(lang, "✓ [Enter / Ctrl+S] 确认生成规则", "✓ [Enter / Ctrl+S] Stage Rule")) + "\n")

	if m.ErrMsg != "" {
		b.WriteString("\n" + StyleError.Render("⚠ "+m.ErrMsg) + "\n")
	}

	// Live real-time nft CLI preview!
	previewCLI := model.ShellQuoteNFT(m.PreviewRawCommand(), true)
	human := m.BuildRule().ExplainHuman(lang)
	b.WriteString("\n" + StyleSubtle.Render(strings.Repeat("─", boxW-6)) + "\n")
	b.WriteString(StyleAccentBold.Render(T(lang, "语义翻译: ", "Meaning:  ")) + TruncateWidth(human, boxW-16) + "\n")
	b.WriteString(StyleAccentBold.Render(T(lang, "实时命令: ", "Live CLI: ")) + StyleCodePreview.Render(TruncateWidth(previewCLI, boxW-16)))

	return StyleModalBox.Width(boxW).Render(b.String())
}
