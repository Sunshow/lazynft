package ui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/sunshow/lazynft/internal/model"
)

// ObjectKind distinguishes creating a Table, Chain, or Set.
type ObjectKind int

const (
	ObjTable ObjectKind = iota
	ObjChain
	ObjSet
)

type chainPreset struct {
	LabelCN  string
	LabelEN  string
	Type     model.ChainType
	Hook     model.ChainHook
	Priority int
}

var chainPresets = []chainPreset{
	{LabelCN: "入站过滤 (filter/input 0)", LabelEN: "Input Filter (0)", Type: model.ChainTypeFilter, Hook: model.HookInput, Priority: 0},
	{LabelCN: "转发过滤 (filter/forward 0)", LabelEN: "Forward Filter (0)", Type: model.ChainTypeFilter, Hook: model.HookForward, Priority: 0},
	{LabelCN: "出站过滤 (filter/output 0)", LabelEN: "Output Filter (0)", Type: model.ChainTypeFilter, Hook: model.HookOutput, Priority: 0},
	{LabelCN: "端口转发 (nat/prerouting -100)", LabelEN: "Prerouting DNAT (-100)", Type: model.ChainTypeNAT, Hook: model.HookPrerouting, Priority: -100},
	{LabelCN: "出口伪装 (nat/postrouting 100)", LabelEN: "Postrouting SNAT (100)", Type: model.ChainTypeNAT, Hook: model.HookPostrouting, Priority: 100},
	{LabelCN: "自定义子链 (无Hook, 供 jump)", LabelEN: "Regular Sub-chain (jump)", Type: model.ChainTypeNone, Hook: model.HookNone, Priority: 0},
}

var setTypes = []string{"ipv4_addr", "ipv6_addr", "inet_service"}

// ObjectCreateModal guides creation of Tables, Chains, or Sets without writing any nft syntax.
type ObjectCreateModal struct {
	Kind      ObjectKind
	FocusRow  int
	FamilyIdx int
	TargetTbl *model.Table

	// Table fields
	InName         textinput.Model
	InitStdChains  bool

	// Chain fields
	PresetIdx int
	PolicyIdx int // 0=accept, 1=drop
	InPrio    textinput.Model

	// Set fields
	SetTypeIdx   int
	FlagInterval bool
	FlagTimeout  bool
	InTimeout    textinput.Model
	InSetElems   textinput.Model

	ErrMsg string
}

func NewObjectCreateModal(initialKind ObjectKind, currentTable *model.Table) *ObjectCreateModal {
	famIdx := 0
	if currentTable != nil {
		for i, f := range model.AllFamilies {
			if f == currentTable.Family {
				famIdx = i
				break
			}
		}
	} else {
		initialKind = ObjTable
	}

	defName := "filter"
	if initialKind == ObjChain {
		defName = "input"
	} else if initialKind == ObjSet {
		defName = "blacklist"
	}

	m := &ObjectCreateModal{
		Kind:          initialKind,
		FocusRow:      1,
		FamilyIdx:     famIdx,
		TargetTbl:     currentTable,
		InName:        newInput("输入英文/下划线名称", defName, 32),
		InitStdChains: true,
		PresetIdx:     0,
		PolicyIdx:     0,
		InPrio:        newInput("0", "0", 12),
		SetTypeIdx:    0,
		FlagInterval:  true,
		FlagTimeout:   false,
		InTimeout:     newInput("如 1h, 24h, 30m", "24h", 18),
		InSetElems:    newInput("可选初始元素，如 198.51.100.7, 10.0.0.0/8", "", 40),
	}
	m.syncFocus()
	return m
}

func (m *ObjectCreateModal) maxRows() int {
	switch m.Kind {
	case ObjTable:
		return 5 // Kind, Family, Name, InitStdChains, Submit
	case ObjChain:
		return 6 // Kind, Name, Preset, Policy, Priority, Submit
	default:
		return 7 // Kind, Name, SetType, Flags, Timeout, InitElems, Submit
	}
}

func (m *ObjectCreateModal) syncFocus() {
	m.InName.Blur()
	m.InPrio.Blur()
	m.InTimeout.Blur()
	m.InSetElems.Blur()

	switch m.Kind {
	case ObjTable:
		if m.FocusRow == 2 {
			m.InName.Focus()
		}
	case ObjChain:
		if m.FocusRow == 1 {
			m.InName.Focus()
		} else if m.FocusRow == 4 {
			m.InPrio.Focus()
		}
	case ObjSet:
		if m.FocusRow == 1 {
			m.InName.Focus()
		} else if m.FocusRow == 4 {
			m.InTimeout.Focus()
		} else if m.FocusRow == 5 {
			m.InSetElems.Focus()
		}
	}
}

func (m *ObjectCreateModal) switchKind(newKind ObjectKind) {
	if newKind != ObjTable && m.TargetTbl == nil {
		m.ErrMsg = "当前尚无任何表，请先创建表 (Table)"
		return
	}
	m.Kind = newKind
	m.ErrMsg = ""
	switch newKind {
	case ObjTable:
		m.InName.SetValue("filter")
	case ObjChain:
		m.InName.SetValue("custom_in")
	case ObjSet:
		m.InName.SetValue("ip_list")
	}
	m.syncFocus()
}

func (m *ObjectCreateModal) PreviewCommands() []string {
	name := strings.TrimSpace(m.InName.Value())
	if name == "" {
		name = "unnamed"
	}

	switch m.Kind {
	case ObjTable:
		fam := model.AllFamilies[m.FamilyIdx]
		cmds := []string{fmt.Sprintf("add table %s %s", fam, name)}
		if m.InitStdChains && (fam == model.FamilyInet || fam == model.FamilyIP || fam == model.FamilyIP6) {
			cmds = append(cmds,
				fmt.Sprintf("add chain %s %s input { type filter hook input priority 0; policy accept; }", fam, name),
				fmt.Sprintf("add chain %s %s forward { type filter hook forward priority 0; policy accept; }", fam, name),
				fmt.Sprintf("add chain %s %s output { type filter hook output priority 0; policy accept; }", fam, name),
			)
		}
		return cmds

	case ObjChain:
		if m.TargetTbl == nil {
			return nil
		}
		pr := chainPresets[m.PresetIdx]
		prio, err := strconv.Atoi(strings.TrimSpace(m.InPrio.Value()))
		if err != nil {
			prio = pr.Priority
		}
		pol := model.PolicyAccept
		if m.PolicyIdx == 1 {
			pol = model.PolicyDrop
		}
		c := &model.Chain{
			Family:   m.TargetTbl.Family,
			Table:    m.TargetTbl.Name,
			Name:     name,
			Type:     pr.Type,
			Hook:     pr.Hook,
			Priority: prio,
			Policy:   pol,
		}
		return []string{c.RenderAddChainCommand()}

	default:
		if m.TargetTbl == nil {
			return nil
		}
		var flags []string
		if m.FlagInterval && setTypes[m.SetTypeIdx] != "inet_service" {
			flags = append(flags, "interval")
		} else if m.FlagInterval && setTypes[m.SetTypeIdx] == "inet_service" {
			flags = append(flags, "interval")
		}
		timeout := ""
		if m.FlagTimeout {
			flags = append(flags, "timeout")
			timeout = strings.TrimSpace(m.InTimeout.Value())
		}
		s := &model.Set{
			Family:  m.TargetTbl.Family,
			Table:   m.TargetTbl.Name,
			Name:    name,
			KeyType: setTypes[m.SetTypeIdx],
			Flags:   flags,
			Timeout: timeout,
		}
		cmds := []string{s.RenderAddSetCommand()}
		if rawElems := strings.TrimSpace(m.InSetElems.Value()); rawElems != "" {
			var elems []model.SetElement
			for _, p := range strings.Split(rawElems, ",") {
				p = strings.TrimSpace(p)
				if p != "" {
					elems = append(elems, model.SetElement{Value: p})
				}
			}
			if lit := model.RenderElementsLiteral(elems); lit != "" {
				cmds = append(cmds, fmt.Sprintf("add element %s %s %s %s", s.Family, s.Table, s.Name, lit))
			}
		}
		return cmds
	}
}

func (m *ObjectCreateModal) Update(msg tea.KeyMsg) (*model.StagedOp, bool, tea.Cmd) {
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
		op, err := m.submit()
		if err != nil {
			m.ErrMsg = err.Error()
			return nil, false, nil
		}
		return op, true, nil
	}

	// Row 0: Switch ObjectKind (Table / Chain / Set)
	if m.FocusRow == 0 {
		if key == "left" || key == "h" {
			m.switchKind(ObjectKind((int(m.Kind) + 2) % 3))
			return nil, false, nil
		}
		if key == "right" || key == "l" || key == " " {
			m.switchKind(ObjectKind((int(m.Kind) + 1) % 3))
			return nil, false, nil
		}
	}

	// Submit button row
	if m.FocusRow == maxR-1 && (key == "enter" || key == " ") {
		op, err := m.submit()
		if err != nil {
			m.ErrMsg = err.Error()
			return nil, false, nil
		}
		return op, true, nil
	}

	// Kind-specific rows
	switch m.Kind {
	case ObjTable:
		if m.FocusRow == 1 {
			if key == "left" || key == "h" {
				m.FamilyIdx = (m.FamilyIdx - 1 + len(model.AllFamilies)) % len(model.AllFamilies)
				return nil, false, nil
			}
			if key == "right" || key == "l" || key == " " {
				m.FamilyIdx = (m.FamilyIdx + 1) % len(model.AllFamilies)
				return nil, false, nil
			}
		} else if m.FocusRow == 3 && (key == " " || key == "enter" || key == "left" || key == "right") {
			m.InitStdChains = !m.InitStdChains
			return nil, false, nil
		} else if m.FocusRow == 2 {
			if key == "enter" {
				m.FocusRow++
				m.syncFocus()
				return nil, false, nil
			}
			var cmd tea.Cmd
			m.InName, cmd = m.InName.Update(msg)
			return nil, false, cmd
		}

	case ObjChain:
		if m.FocusRow == 1 {
			if key == "enter" {
				m.FocusRow++
				m.syncFocus()
				return nil, false, nil
			}
			var cmd tea.Cmd
			m.InName, cmd = m.InName.Update(msg)
			return nil, false, cmd
		} else if m.FocusRow == 2 {
			if key == "left" || key == "h" {
				m.PresetIdx = (m.PresetIdx - 1 + len(chainPresets)) % len(chainPresets)
			} else if key == "right" || key == "l" || key == " " {
				m.PresetIdx = (m.PresetIdx + 1) % len(chainPresets)
			}
			m.InPrio.SetValue(strconv.Itoa(chainPresets[m.PresetIdx].Priority))
			return nil, false, nil
		} else if m.FocusRow == 3 {
			if key == "left" || key == "right" || key == "h" || key == "l" || key == " " {
				m.PolicyIdx = 1 - m.PolicyIdx
				return nil, false, nil
			}
		} else if m.FocusRow == 4 {
			if key == "enter" {
				m.FocusRow++
				m.syncFocus()
				return nil, false, nil
			}
			var cmd tea.Cmd
			m.InPrio, cmd = m.InPrio.Update(msg)
			return nil, false, cmd
		}

	case ObjSet:
		if m.FocusRow == 1 {
			if key == "enter" {
				m.FocusRow++
				m.syncFocus()
				return nil, false, nil
			}
			var cmd tea.Cmd
			m.InName, cmd = m.InName.Update(msg)
			return nil, false, cmd
		} else if m.FocusRow == 2 {
			if key == "left" || key == "h" {
				m.SetTypeIdx = (m.SetTypeIdx - 1 + len(setTypes)) % len(setTypes)
			} else if key == "right" || key == "l" || key == " " {
				m.SetTypeIdx = (m.SetTypeIdx + 1) % len(setTypes)
			}
			return nil, false, nil
		} else if m.FocusRow == 3 {
			if key == " " || key == "i" {
				m.FlagInterval = !m.FlagInterval
			} else if key == "t" || key == "right" || key == "left" {
				m.FlagTimeout = !m.FlagTimeout
			}
			return nil, false, nil
		} else if m.FocusRow == 4 {
			var cmd tea.Cmd
			m.InTimeout, cmd = m.InTimeout.Update(msg)
			return nil, false, cmd
		} else if m.FocusRow == 5 {
			if key == "enter" {
				op, err := m.submit()
				if err != nil {
					m.ErrMsg = err.Error()
					return nil, false, nil
				}
				return op, true, nil
			}
			var cmd tea.Cmd
			m.InSetElems, cmd = m.InSetElems.Update(msg)
			return nil, false, cmd
		}
	}

	return nil, false, nil
}

func (m *ObjectCreateModal) submit() (*model.StagedOp, error) {
	name := strings.TrimSpace(m.InName.Value())
	if err := model.ValidateIdentifier(name); err != nil {
		return nil, err
	}
	cmds := m.PreviewCommands()
	if len(cmds) == 0 {
		return nil, fmt.Errorf("无法生成创建命令")
	}

	switch m.Kind {
	case ObjTable:
		fam := model.AllFamilies[m.FamilyIdx]
		return &model.StagedOp{
			Kind:      model.OpAddTable,
			SummaryCN: fmt.Sprintf("新建表 %s %s", fam, name),
			SummaryEN: fmt.Sprintf("Create table %s %s", fam, name),
			Commands:  cmds,
		}, nil
	case ObjChain:
		warn := ""
		if m.PolicyIdx == 1 && chainPresets[m.PresetIdx].Hook == model.HookInput {
			warn = "注意: 新入站链默认策略为 DROP，提交前请确保已添加 SSH 放行规则！"
		}
		return &model.StagedOp{
			Kind:        model.OpAddChain,
			SummaryCN:   fmt.Sprintf("在 %s %s 中新建链 %s", m.TargetTbl.Family, m.TargetTbl.Name, name),
			SummaryEN:   fmt.Sprintf("Create chain %s in %s %s", name, m.TargetTbl.Family, m.TargetTbl.Name),
			Commands:    cmds,
			RiskWarning: warn,
		}, nil
	default:
		return &model.StagedOp{
			Kind:      model.OpAddSet,
			SummaryCN: fmt.Sprintf("在 %s %s 中新建集合 @%s (%s)", m.TargetTbl.Family, m.TargetTbl.Name, name, setTypes[m.SetTypeIdx]),
			SummaryEN: fmt.Sprintf("Create set @%s (%s) in %s %s", name, setTypes[m.SetTypeIdx], m.TargetTbl.Family, m.TargetTbl.Name),
			Commands:  cmds,
		}, nil
	}
}

func (m *ObjectCreateModal) View(lang string, maxW int) string {
	boxW := 78
	if maxW-6 < boxW {
		boxW = maxW - 6
	}
	var b strings.Builder
	b.WriteString(StyleTitle.Render(T(lang, "➕ 新建表 / 链 / 集合向导", "➕ Create Table / Chain / Set")) + "\n")
	b.WriteString(StyleSubtle.Render(T(lang, "[Tab/↑↓] 移动  [←/→/Space] 切换选项  [Ctrl+S] 确认创建  [Esc] 取消", "[Tab/↑↓] Move  [←/→/Space] Cycle  [Ctrl+S] Create  [Esc] Cancel")) + "\n\n")

	row := func(idx int, lCN, lEN, content string) {
		cur := "  "
		st := StyleSubtle
		if m.FocusRow == idx {
			cur = StyleAccentBold.Render("▸ ")
			st = StyleAccentBold
		}
		b.WriteString(cur + st.Render(PadRight(T(lang, lCN, lEN), 16)) + " " + content + "\n")
	}

	kindLabels := []string{
		T(lang, "1. 表 (Table)", "1. Table"),
		T(lang, "2. 链 (Chain)", "2. Chain"),
		T(lang, "3. 集合 (Set)", "3. Set"),
	}
	row(0, "创建对象类型", "Object Type", renderOptionChips(nil, kindLabels, int(m.Kind), m.FocusRow == 0))

	switch m.Kind {
	case ObjTable:
		famLabels := []string{"inet(双栈推荐)", "ip(仅IPv4)", "ip6(仅IPv6)", "bridge", "netdev", "arp"}
		row(1, "协议簇(Family)", "Family", renderOptionChips(nil, famLabels, m.FamilyIdx, m.FocusRow == 1))
		row(2, "表名称", "Table Name", m.InName.View())
		chk := "[ ] 仅创建空表"
		if m.InitStdChains {
			chk = StyleCodePreview.Render("[✓] 自动附带创建 input / forward / output 标准挂载链")
		}
		row(3, "快捷初始化", "Auto Chains", chk)

	case ObjChain:
		b.WriteString("  " + StyleSubtle.Render(PadRight(T(lang, "所属目标表", "Target Table"), 16)) + " " +
			StyleAccentBold.Render(fmt.Sprintf("%s %s", m.TargetTbl.Family, m.TargetTbl.Name)) + "\n")
		row(1, "链名称", "Chain Name", m.InName.View())
		var pLabels []string
		for _, p := range chainPresets {
			pLabels = append(pLabels, T(lang, p.LabelCN, p.LabelEN))
		}
		row(2, "挂载用途预设", "Hook Preset", pLabels[m.PresetIdx]+"  "+StyleSubtle.Render("(←/→ 切换 6 种预设)"))
		if chainPresets[m.PresetIdx].Type == model.ChainTypeFilter {
			polLabels := []string{"ACCEPT (默认放行)", "DROP (默认丢弃)"}
			row(3, "默认策略", "Default Policy", renderOptionChips(nil, polLabels, m.PolicyIdx, m.FocusRow == 3))
		} else {
			row(3, "默认策略", "Default Policy", StyleSubtle.Render("(NAT/自定义子链无需设置 DROP 策略)"))
		}
		row(4, "内核优先级", "Priority", m.InPrio.View()+" "+StyleSubtle.Render("(越小越先执行: dstnat=-100, filter=0, srcnat=100)"))

	case ObjSet:
		b.WriteString("  " + StyleSubtle.Render(PadRight(T(lang, "所属目标表", "Target Table"), 16)) + " " +
			StyleAccentBold.Render(fmt.Sprintf("%s %s", m.TargetTbl.Family, m.TargetTbl.Name)) + "\n")
		row(1, "集合名称", "Set Name", m.InName.View()+" "+StyleSubtle.Render("(规则中通过 @名称 引用)"))
		typeLabels := []string{"ipv4_addr (IPv4/网段)", "ipv6_addr (IPv6/网段)", "inet_service (端口号)"}
		row(2, "元素类型", "Element Type", renderOptionChips(nil, typeLabels, m.SetTypeIdx, m.FocusRow == 2))
		f1 := "[ ] interval(网段/范围)"
		if m.FlagInterval {
			f1 = StyleCodePreview.Render("[✓] interval(网段/范围)")
		}
		f2 := "[ ] timeout(自动过期)"
		if m.FlagTimeout {
			f2 = StyleWarning.Render("[✓] timeout(自动过期)")
		}
		row(3, "特性开关", "Set Flags", f1+"  "+f2+" "+StyleSubtle.Render("([Space]网段 / [t]过期)"))
		row(4, "默认过期时长", "Default Timeout", m.InTimeout.View())
		row(5, "初始元素(可选)", "Initial Elems", m.InSetElems.View())
	}

	maxR := m.maxRows()
	btn := lipgloss.NewStyle().Bold(true).Foreground(ColAccent)
	if m.FocusRow == maxR-1 {
		btn = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#16A34A")).Padding(0, 2)
	}
	b.WriteString("\n  " + btn.Render(T(lang, "✓ [Enter / Ctrl+S] 确认加入待提交队列", "✓ [Enter / Ctrl+S] Stage Object")) + "\n")
	if m.ErrMsg != "" {
		b.WriteString("\n" + StyleError.Render("⚠ "+m.ErrMsg) + "\n")
	}

	cmds := m.PreviewCommands()
	if len(cmds) > 0 {
		b.WriteString("\n" + StyleSubtle.Render(strings.Repeat("─", boxW-6)) + "\n")
		for _, c := range cmds {
			b.WriteString(StyleCodePreview.Render(TruncateWidth(model.ShellQuoteNFT(c, true), boxW-6)) + "\n")
		}
	}

	return StyleModalBox.Width(boxW).Render(strings.TrimRight(b.String(), "\n"))
}

// SetElementModal allows adding one or multiple IPs/CIDRs/ports into an existing Set.
type SetElementModal struct {
	TargetSet *model.Set
	FocusRow  int
	InValues  textinput.Model
	InTimeout textinput.Model
	InComment textinput.Model
	ErrMsg    string
}

func NewSetElementModal(s *model.Set) *SetElementModal {
	ph := "多个元素用逗号分隔，如 198.51.100.9, 203.0.113.0/24"
	if strings.Contains(s.KeyType, "service") {
		ph = "多个端口用逗号分隔，如 80, 443, 8000-8010"
	}
	m := &SetElementModal{
		TargetSet: s,
		FocusRow:  0,
		InValues:  newInput(ph, "", 46),
		InTimeout: newInput("留空使用集合默认，或如 30m, 2h, 7d", "", 30),
		InComment: newInput("可选备注", "", 30),
	}
	m.InValues.Focus()
	return m
}

func (m *SetElementModal) syncFocus() {
	m.InValues.Blur()
	m.InTimeout.Blur()
	m.InComment.Blur()
	switch m.FocusRow {
	case 0:
		m.InValues.Focus()
	case 1:
		m.InTimeout.Focus()
	case 2:
		m.InComment.Focus()
	}
}

func (m *SetElementModal) buildOp() (*model.StagedOp, error) {
	raw := strings.TrimSpace(m.InValues.Value())
	if raw == "" {
		return nil, fmt.Errorf("请输入至少一个元素值")
	}
	if strings.Contains(m.TargetSet.KeyType, "addr") {
		if err := model.ValidateAddrExpr(raw); err != nil {
			return nil, err
		}
	} else if strings.Contains(m.TargetSet.KeyType, "service") {
		if err := model.ValidatePortExpr(raw); err != nil {
			return nil, err
		}
	}
	to := strings.TrimSpace(m.InTimeout.Value())
	if to != "" && !m.TargetSet.HasFlag("timeout") {
		return nil, fmt.Errorf("该集合创建时未开启 flags timeout，不能指定单元素过期时间（请留空过期时间）")
	}
	cmt := strings.TrimSpace(m.InComment.Value())
	var elems []model.SetElement
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			elems = append(elems, model.SetElement{Value: p, Timeout: to, Comment: cmt})
		}
	}
	lit := model.RenderElementsLiteral(elems)
	cmd := fmt.Sprintf("add element %s %s %s %s", m.TargetSet.Family, m.TargetSet.Table, m.TargetSet.Name, lit)
	return &model.StagedOp{
		Kind:      model.OpAddElement,
		SummaryCN: fmt.Sprintf("向集合 @%s 添加元素 %s", m.TargetSet.Name, lit),
		SummaryEN: fmt.Sprintf("Add elements %s to @%s", lit, m.TargetSet.Name),
		Commands:  []string{cmd},
	}, nil
}

func (m *SetElementModal) Update(msg tea.KeyMsg) (*model.StagedOp, bool, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		return nil, true, nil
	case "tab", "down":
		m.FocusRow = (m.FocusRow + 1) % 4
		m.syncFocus()
		return nil, false, nil
	case "shift+tab", "up":
		m.FocusRow = (m.FocusRow + 3) % 4
		m.syncFocus()
		return nil, false, nil
	case "ctrl+s":
		op, err := m.buildOp()
		if err != nil {
			m.ErrMsg = err.Error()
			return nil, false, nil
		}
		return op, true, nil
	case "enter":
		if m.FocusRow >= 2 {
			op, err := m.buildOp()
			if err != nil {
				m.ErrMsg = err.Error()
				return nil, false, nil
			}
			return op, true, nil
		}
		m.FocusRow++
		m.syncFocus()
		return nil, false, nil
	}
	var cmd tea.Cmd
	switch m.FocusRow {
	case 0:
		m.InValues, cmd = m.InValues.Update(msg)
	case 1:
		m.InTimeout, cmd = m.InTimeout.Update(msg)
	case 2:
		m.InComment, cmd = m.InComment.Update(msg)
	}
	m.ErrMsg = ""
	return nil, false, cmd
}

func (m *SetElementModal) View(lang string, maxW int) string {
	boxW := 72
	if maxW-6 < boxW {
		boxW = maxW - 6
	}
	var b strings.Builder
	b.WriteString(StyleTitle.Render(fmt.Sprintf("📦 向集合 @%s (%s) 批量添加元素", m.TargetSet.Name, m.TargetSet.KeyType)) + "\n\n")
	row := func(idx int, label string, view string) {
		cur := "  "
		st := StyleSubtle
		if m.FocusRow == idx {
			cur = StyleAccentBold.Render("▸ ")
			st = StyleAccentBold
		}
		b.WriteString(cur + st.Render(PadRight(label, 14)) + " " + view + "\n")
	}
	row(0, T(lang, "元素列表", "Elements"), m.InValues.View())
	row(1, T(lang, "过期时间", "Timeout"), m.InTimeout.View())
	row(2, T(lang, "备注(可选)", "Comment"), m.InComment.View())

	btn := lipgloss.NewStyle().Bold(true).Foreground(ColAccent)
	if m.FocusRow == 3 {
		btn = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#16A34A")).Padding(0, 2)
	}
	b.WriteString("\n  " + btn.Render(T(lang, "✓ [Enter / Ctrl+S] 确认添加元素", "✓ [Enter / Ctrl+S] Stage Elements")) + "\n")
	if m.ErrMsg != "" {
		b.WriteString("\n" + StyleError.Render("⚠ "+m.ErrMsg) + "\n")
	}
	return StyleModalBox.Width(boxW).Render(b.String())
}

// ConfirmModal asks for explicit user confirmation before destructive operations.
type ConfirmModal struct {
	Title     string
	Body      string
	PendingOp model.StagedOp
}

func (c *ConfirmModal) View(lang string, maxW int) string {
	boxW := 68
	if maxW-6 < boxW {
		boxW = maxW - 6
	}
	var b strings.Builder
	b.WriteString(StyleWarning.Render("⚠ "+c.Title) + "\n\n")
	b.WriteString(c.Body + "\n\n")
	for _, cmd := range c.PendingOp.Commands {
		b.WriteString(StyleCodePreview.Render("  "+model.ShellQuoteNFT(cmd, true)) + "\n")
	}
	b.WriteString("\n" + StyleKeyHint.Render(T(lang, "[Y / Enter] 确认加入事务", "[Y / Enter] Confirm")) + "    " +
		StyleSubtle.Render(T(lang, "[N / Esc] 取消", "[N / Esc] Cancel")))
	return StyleModalBox.Width(boxW).Render(b.String())
}
