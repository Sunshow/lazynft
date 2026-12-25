package ui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/sunshow/lazynft/internal/model"
)

type TreeKind int

const (
	TreeTable TreeKind = iota
	TreeChain
	TreeSet
)

type TreeItem struct {
	Kind  TreeKind
	Table *model.Table
	Chain *model.Chain
	Set   *model.Set
}

func buildTreeItems(rs *model.Ruleset) []TreeItem {
	if rs == nil {
		return nil
	}
	var out []TreeItem
	for _, t := range rs.Tables {
		out = append(out, TreeItem{Kind: TreeTable, Table: t})
		for _, c := range t.Chains {
			out = append(out, TreeItem{Kind: TreeChain, Table: t, Chain: c})
		}
		for _, s := range t.Sets {
			out = append(out, TreeItem{Kind: TreeSet, Table: t, Set: s})
		}
	}
	return out
}

func (a *AppModel) renderExplorerView(bodyW, bodyH int) string {
	// Bottom Syntax Lens takes 6 lines (including border)
	lensH := 6
	if bodyH < 18 {
		lensH = 5
	}
	topPaneH := bodyH - lensH
	if topPaneH < 8 {
		topPaneH = 8
	}

	leftW := 34
	if bodyW > 130 {
		leftW = 40
	} else if bodyW < 92 {
		leftW = 28
	}
	rightW := bodyW - leftW - 1
	if rightW < 36 {
		rightW = 36
	}

	leftBox := a.renderTreePane(leftW, topPaneH)
	rightBox := a.renderRightPane(rightW, topPaneH)
	topSplit := lipgloss.JoinHorizontal(lipgloss.Top, leftBox, " ", rightBox)

	lensBox := a.renderSyntaxLens(bodyW, lensH)
	return lipgloss.JoinVertical(lipgloss.Left, topSplit, lensBox)
}

func (a *AppModel) renderTreePane(boxW, boxH int) string {
	innerW := boxW - 4
	innerH := boxH - 2
	if innerW < 10 {
		innerW = 10
	}
	if innerH < 3 {
		innerH = 3
	}

	var lines []string
	hdr := StyleTitle.Render(TruncateWidth(T(a.lang, "表 / 链 / 集合 ([n]新建)", "Tables / Chains / Sets ([n]New)"), innerW))
	lines = append(lines, hdr)

	if len(a.treeItems) == 0 {
		lines = append(lines, "")
		lines = append(lines, StyleSubtle.Render(TruncateWidth(T(a.lang, "当前没有任何规则表", "No tables in ruleset"), innerW)))
		lines = append(lines, StyleKeyHint.Render(TruncateWidth(T(a.lang, "按 [n] 新建表 或按 [2] 使用向导", "Press [n] New Table or [2] Wizards"), innerW)))
	} else {
		visibleRows := innerH - 1
		start := 0
		if a.treeCursor >= visibleRows {
			start = a.treeCursor - visibleRows + 1
		}
		end := start + visibleRows
		if end > len(a.treeItems) {
			end = len(a.treeItems)
		}

		for i := start; i < end; i++ {
			it := a.treeItems[i]
			isLastInTable := i+1 >= len(a.treeItems) || a.treeItems[i+1].Kind == TreeTable
			branch := "├─"
			if isLastInTable {
				branch = "└─"
			}
			var plain string
			switch it.Kind {
			case TreeTable:
				badge := ""
				if it.Table.Handle >= StagedVirtualHandleMin {
					badge = " *"
				}
				plain = fmt.Sprintf("[%s] %s%s", it.Table.Family, it.Table.Name, badge)
			case TreeChain:
				c := it.Chain
				meta := "sub"
				if c.IsBaseChain() {
					pol := ""
					if c.Policy == model.PolicyDrop {
						pol = " DROP"
					} else if c.Policy == model.PolicyAccept && c.Type == model.ChainTypeFilter {
						pol = " ACC"
					}
					meta = fmt.Sprintf("%s/%d%s", shortHook(c.Hook), c.Priority, pol)
				}
				plain = fmt.Sprintf(" %s %s [%s] (%d)", branch, c.Name, meta, len(c.Rules))
			case TreeSet:
				s := it.Set
				plain = fmt.Sprintf(" %s @%s (%d)", branch, s.Name, len(s.Elements))
			}

			rowStr := PadRight(plain, innerW)
			if i == a.treeCursor {
				rowStr = StyleSelectedRow.Render(rowStr)
			} else {
				switch it.Kind {
				case TreeTable:
					rowStr = StyleAccentBold.Render(rowStr)
				case TreeChain:
					if it.Chain.Policy == model.PolicyDrop {
						// Highlight DROP chains subtly
						rowStr = lipgloss.NewStyle().Foreground(ColText).Render(rowStr)
					}
				case TreeSet:
					rowStr = lipgloss.NewStyle().Foreground(ColPurple).Render(rowStr)
				}
			}
			lines = append(lines, rowStr)
		}
	}

	st := StylePaneBlurred
	if a.explorerFocus == 0 {
		st = StylePaneFocused
	}
	return st.Width(boxW - 2).Height(innerH).Render(FitPaneContent(lines, innerW, innerH))
}

func shortHook(h model.ChainHook) string {
	switch h {
	case model.HookPrerouting:
		return "pre"
	case model.HookPostrouting:
		return "post"
	case model.HookForward:
		return "fwd"
	case model.HookInput:
		return "in"
	case model.HookOutput:
		return "out"
	case model.HookIngress:
		return "ingr"
	default:
		return string(h)
	}
}

func (a *AppModel) renderRightPane(boxW, boxH int) string {
	innerW := boxW - 4
	innerH := boxH - 2
	if innerW < 20 {
		innerW = 20
	}
	if innerH < 3 {
		innerH = 3
	}

	st := StylePaneBlurred
	if a.explorerFocus == 1 {
		st = StylePaneFocused
	}

	it := a.selectedTreeItem()
	if it == nil {
		content := StyleSubtle.Render(T(a.lang, "按 [n] 创建您的第一张 nftables 规则表，或切换到 [2] 快捷场景向导一键生成防火墙基线。", "Press [n] to create a table, or [2] to launch a Quick Wizard."))
		return st.Width(boxW - 2).Height(innerH).Render(content)
	}

	if it.Kind == TreeSet && it.Set != nil {
		return st.Width(boxW - 2).Height(innerH).Render(a.renderSetElementsPane(it.Set, innerW, innerH))
	}

	chain := a.selectedChain()
	if chain == nil {
		// Table with no chains yet
		msg := fmt.Sprintf(
			T(a.lang, "表 [%s %s] 当前还没有任何规则链。\n\n按 [n] 为该表新建挂载链 (如 input / prerouting)。", "Table [%s %s] has no chains yet.\n\nPress [n] to create a chain."),
			it.Table.Family, it.Table.Name,
		)
		return st.Width(boxW - 2).Height(innerH).Render(msg)
	}

	return st.Width(boxW - 2).Height(innerH).Render(a.renderChainRulesPane(chain, innerW, innerH))
}

func (a *AppModel) renderChainRulesPane(c *model.Chain, innerW, innerH int) string {
	var lines []string

	// Title bar with chain metadata & filter indicator
	polBadge := ""
	if c.IsBaseChain() {
		polStr := "policy:accept"
		polStyle := lipgloss.NewStyle().Foreground(ColSuccess).Bold(true)
		if c.Policy == model.PolicyDrop {
			polStr = "policy:DROP"
			polStyle = lipgloss.NewStyle().Foreground(ColDanger).Bold(true)
		}
		if c.Type == model.ChainTypeNAT {
			polStr = "NAT"
			polStyle = lipgloss.NewStyle().Foreground(ColAccent).Bold(true)
		}
		polBadge = fmt.Sprintf(" [%s hook:%s prio:%d %s]", c.Type, c.Hook, c.Priority, polStyle.Render(polStr))
	} else {
		polBadge = " " + StyleSubtle.Render(T(a.lang, "[自定义子链]", "[regular chain]"))
	}

	titleLeft := StyleTitle.Render(fmt.Sprintf("%s %s / %s", c.Family, c.Table, c.Name)) + polBadge
	if a.filterActive {
		titleLeft += "  " + StyleWarning.Render("Filter: "+a.filterInput.View())
	} else if a.filterQuery != "" {
		titleLeft += "  " + StyleWarning.Render(fmt.Sprintf("Filter: %q ([Esc]清除)", a.filterQuery))
	}
	lines = append(lines, titleLeft)

	// Compute dynamic column widths summing cleanly to innerW
	wHandle := 6
	wAction := 7
	wProto := 13
	wTraffic := 11
	wIface := 12
	if innerW < 82 {
		wTraffic = 0
	}
	if innerW < 68 {
		wIface = 0
		wProto = 11
	}
	used := wHandle + 1 + wAction + 1 + wProto + 1
	if wIface > 0 {
		used += wIface + 1
	}
	if wTraffic > 0 {
		used += wTraffic + 1
	}
	rem := innerW - used
	if rem < 12 {
		rem = 12
	}
	wAddr := rem * 55 / 100
	wComment := rem - wAddr - 1
	if wComment < 5 {
		wComment = 5
		wAddr = rem - wComment - 1
	}

	// Table Header
	var hdrCols []string
	hdrCols = append(hdrCols, PadRight("#Hdl", wHandle))
	hdrCols = append(hdrCols, PadRight(T(a.lang, "动作", "Action"), wAction))
	hdrCols = append(hdrCols, PadRight(T(a.lang, "协议/端口", "Proto/Port"), wProto))
	hdrCols = append(hdrCols, PadRight(T(a.lang, "源 → 目标", "Src → Dst"), wAddr))
	if wIface > 0 {
		hdrCols = append(hdrCols, PadRight(T(a.lang, "网卡/状态", "Iface/CT"), wIface))
	}
	if wTraffic > 0 {
		hdrCols = append(hdrCols, PadLeft(T(a.lang, "流量", "Traffic"), wTraffic))
	}
	hdrCols = append(hdrCols, PadRight(T(a.lang, "备注 / 说明", "Comment"), wComment))
	lines = append(lines, StyleSubtle.Underline(true).Render(TruncateWidth(strings.Join(hdrCols, " "), innerW)))

	rules := a.visibleRules(c)
	if len(rules) == 0 {
		lines = append(lines, "")
		if a.filterQuery != "" {
			lines = append(lines, StyleSubtle.Render(T(a.lang, "没有匹配当前搜索过滤条件的规则 (按 Esc 清除过滤)", "No rules match current filter (Press Esc to clear)")))
		} else {
			lines = append(lines, StyleSubtle.Render(T(a.lang, "该链暂无规则 — 按 [a] 打开可视化规则构建器添加规则！", "No rules in this chain — Press [a] to add a rule visually!")))
		}
	} else {
		if a.rightCursor >= len(rules) {
			a.rightCursor = len(rules) - 1
		}
		if a.rightCursor < 0 {
			a.rightCursor = 0
		}

		visibleRows := innerH - 2
		if visibleRows < 1 {
			visibleRows = 1
		}
		start := 0
		if a.rightCursor >= visibleRows {
			start = a.rightCursor - visibleRows + 1
		}
		end := start + visibleRows
		if end > len(rules) {
			end = len(rules)
		}

		for idx := start; idx < end; idx++ {
			r := rules[idx]
			hdlStr := fmt.Sprintf("#%d", r.Handle)
			if r.Handle >= StagedVirtualHandleMin {
				hdlStr = T(a.lang, "*待交", "*NEW")
			}

			protoPort := formatRuleProtoPort(r)
			addrFlow := formatRuleAddrFlow(r)
			ifaceCT := formatRuleIfaceCT(r)
			traffic := "-"
			if r.Counter != nil {
				traffic = fmt.Sprintf("%s/%s", model.FormatPackets(r.Counter.Packets), model.FormatBytes(r.Counter.Bytes))
			} else if r.HasCounter {
				traffic = "0/0 B"
			}
			cmt := r.Comment
			if cmt == "" && r.RateLimit != "" {
				cmt = "limit:" + r.RateLimit
			} else if cmt == "" && r.IsRawOnly {
				cmt = r.RawExpr
			}

			if idx == a.rightCursor {
				// Selected row: build full plain row so selection highlight spans uniformly across all columns!
				verdictPlain := strings.ToUpper(string(r.Verdict))
				if verdictPlain == "" {
					verdictPlain = "COUNT"
				} else if verdictPlain == "MASQUERADE" {
					verdictPlain = "MASQ"
				}
				var cols []string
				cols = append(cols, PadRight(">"+hdlStr, wHandle))
				cols = append(cols, PadRight(verdictPlain, wAction))
				cols = append(cols, PadRight(protoPort, wProto))
				cols = append(cols, PadRight(addrFlow, wAddr))
				if wIface > 0 {
					cols = append(cols, PadRight(ifaceCT, wIface))
				}
				if wTraffic > 0 {
					cols = append(cols, PadLeft(traffic, wTraffic))
				}
				cols = append(cols, PadRight(cmt, wComment))
				rowPlain := PadRight(strings.Join(cols, " "), innerW)
				lines = append(lines, StyleSelectedRow.Render(rowPlain))
			} else {
				var cols []string
				hdlCell := PadRight(" "+hdlStr, wHandle)
				if r.Handle >= StagedVirtualHandleMin {
					hdlCell = StyleWarning.Render(hdlCell)
				} else {
					hdlCell = StyleSubtle.Render(hdlCell)
				}
				cols = append(cols, hdlCell)
				cols = append(cols, RenderVerdictBadge(r.Verdict, wAction))
				cols = append(cols, PadRight(protoPort, wProto))
				cols = append(cols, PadRight(addrFlow, wAddr))
				if wIface > 0 {
					cols = append(cols, StyleSubtle.Render(PadRight(ifaceCT, wIface)))
				}
				if wTraffic > 0 {
					cols = append(cols, StyleSubtle.Render(PadLeft(traffic, wTraffic)))
				}
				cols = append(cols, StyleSubtle.Render(PadRight(cmt, wComment)))
				lines = append(lines, strings.Join(cols, " "))
			}
		}
	}

	return FitPaneContent(lines, innerW, innerH)
}

func (a *AppModel) renderSetElementsPane(s *model.Set, innerW, innerH int) string {
	var lines []string
	flagsStr := strings.Join(s.Flags, ",")
	if flagsStr == "" {
		flagsStr = "none"
	}
	toStr := ""
	if s.Timeout != "" {
		toStr = " timeout:" + s.Timeout
	}
	hdr := StyleTitle.Render(fmt.Sprintf("set %s %s / @%s", s.Family, s.Table, s.Name)) +
		fmt.Sprintf(" [type:%s flags:%s%s]", s.KeyType, flagsStr, toStr)
	lines = append(lines, hdr)

	wVal := 26
	wTimeout := 12
	wExpires := 12
	wCmt := innerW - wVal - wTimeout - wExpires - 3
	if wCmt < 10 {
		wCmt = 10
	}

	colHdr := strings.Join([]string{
		PadRight(T(a.lang, "元素值 (IP/CIDR/Port)", "Element Value"), wVal),
		PadRight(T(a.lang, "设定过期", "Timeout"), wTimeout),
		PadRight(T(a.lang, "剩余寿命", "Expires"), wExpires),
		PadRight(T(a.lang, "备注", "Comment"), wCmt),
	}, " ")
	lines = append(lines, StyleSubtle.Underline(true).Render(TruncateWidth(colHdr, innerW)))

	if len(s.Elements) == 0 {
		lines = append(lines, "")
		if s.IsDynamic {
			lines = append(lines, StyleSubtle.Render(T(a.lang, "该集合为内核动态限速统计集合 (flags dynamic)，由触发规则的数据包在内核实时自动填充。", "Dynamic kernel meter set (populated automatically by live matching packets).")))
		} else {
			lines = append(lines, StyleSubtle.Render(T(a.lang, "该集合当前为空 — 按 [a] 批量添加 IP/网段/端口元素！", "Set is empty — Press [a] to add elements!")))
		}
	} else {
		if a.rightCursor >= len(s.Elements) {
			a.rightCursor = len(s.Elements) - 1
		}
		if a.rightCursor < 0 {
			a.rightCursor = 0
		}
		visibleRows := innerH - 2
		start := 0
		if a.rightCursor >= visibleRows {
			start = a.rightCursor - visibleRows + 1
		}
		end := start + visibleRows
		if end > len(s.Elements) {
			end = len(s.Elements)
		}
		for i := start; i < end; i++ {
			el := s.Elements[i]
			to := el.Timeout
			if to == "" {
				to = s.Timeout
			}
			if to == "" {
				to = T(a.lang, "永久", "perm")
			}
			exp := el.Expires
			if exp == "" {
				exp = "-"
			}
			prefix := "  "
			if i == a.rightCursor {
				prefix = "> "
			}
			rowPlain := PadRight(strings.Join([]string{
				PadRight(prefix+el.Value, wVal),
				PadRight(to, wTimeout),
				PadRight(exp, wExpires),
				PadRight(el.Comment, wCmt),
			}, " "), innerW)
			if i == a.rightCursor {
				lines = append(lines, StyleSelectedRow.Render(rowPlain))
			} else {
				lines = append(lines, rowPlain)
			}
		}
	}

	return FitPaneContent(lines, innerW, innerH)
}

func (a *AppModel) renderSyntaxLens(boxW, boxH int) string {
	innerW := boxW - 4
	innerH := boxH - 2
	if innerH < 2 {
		innerH = 2
	}

	var lines []string
	it := a.selectedTreeItem()
	useSudo := a.backend.UseSudo()

	if it != nil && it.Kind == TreeSet && it.Set != nil {
		s := it.Set
		createCLI := model.ShellQuoteNFT(s.RenderAddSetCommand(), useSudo)
		lines = append(lines, StyleAccentBold.Render(T(a.lang, "集合语法 ([y] 复制命令): ", "Set Syntax ([y] Copy): "))+
			T(a.lang, fmt.Sprintf("在规则源/目标地址栏输入 @%s 即可高效匹配此集合中全部 %d 个条目", s.Name, len(s.Elements)),
				fmt.Sprintf("Reference via @%s in rules (%d elements)", s.Name, len(s.Elements))))
		lines = append(lines, StyleCodePreview.Render(TruncateWidth(createCLI, innerW)))
		if len(s.Elements) > 0 && a.rightCursor >= 0 && a.rightCursor < len(s.Elements) {
			el := s.Elements[a.rightCursor]
			addEl := model.ShellQuoteNFT(fmt.Sprintf("add element %s %s %s { %s }", s.Family, s.Table, s.Name, el.Value), useSudo)
			delEl := model.ShellQuoteNFT(fmt.Sprintf("delete element %s %s %s { %s }", s.Family, s.Table, s.Name, el.Value), useSudo)
			lines = append(lines, StyleSubtle.Render(TruncateWidth(fmt.Sprintf("增删单元素: %s   |   %s", addEl, delEl), innerW)))
		}
	} else if c := a.selectedChain(); c != nil {
		rules := a.visibleRules(c)
		if len(rules) > 0 && a.rightCursor >= 0 && a.rightCursor < len(rules) {
			r := rules[a.rightCursor]
			addCLI := model.ShellQuoteNFT(r.RenderAddCommand("add", 0, a.selectedTable()), useSudo)
			lines = append(lines, StyleAccentBold.Render(T(a.lang, "规则语义: ", "Meaning:  "))+TruncateWidth(r.ExplainHuman(a.lang), innerW-10))
			lines = append(lines, StyleAccentBold.Render(T(a.lang, "等价命令: ", "CLI ([y]): "))+StyleCodePreview.Render(TruncateWidth(addCLI, innerW-10)))
			if r.Handle > 0 && r.Handle < StagedVirtualHandleMin {
				delCLI := model.ShellQuoteNFT(r.RenderDeleteCommand(), useSudo)
				insCLI := fmt.Sprintf("insert rule %s %s %s position %d ...", r.Family, r.Table, r.Chain, r.Handle)
				lines = append(lines, StyleSubtle.Render(TruncateWidth(fmt.Sprintf("句柄操作(Handle #%d): 删除 -> %s  |  前插 -> %s", r.Handle, delCLI, model.ShellQuoteNFT(insCLI, useSudo)), innerW)))
			} else {
				lines = append(lines, StyleWarning.Render(TruncateWidth(T(a.lang, "* 此规则位于待提交队列中 — 按 [S] 原子提交至内核生效，或按 [u] 撤销", "* Rule is staged in transaction queue — Press [S] to apply or [u] to undo"), innerW)))
			}
		} else {
			chainCLI := model.ShellQuoteNFT(c.RenderAddChainCommand(), useSudo)
			lines = append(lines, StyleAccentBold.Render(T(a.lang, "链定义语法: ", "Chain CLI: "))+StyleCodePreview.Render(TruncateWidth(chainCLI, innerW-12)))
			lines = append(lines, StyleSubtle.Render(TruncateWidth(T(a.lang, "提示: 按 [a] 可视化添加规则 | 按 [p] 切换默认策略 (ACCEPT/DROP) | 按 [y] 复制上方命令", "Hint: [a] Add Rule | [p] Toggle Default Policy | [y] Copy CLI"), innerW)))
		}
	} else {
		lines = append(lines, StyleSubtle.Render(T(a.lang, "语法透视：移动光标选中任意表、链、集合或规则，此处实时解析规则语义并展示可直接复制的标准 nft 命令。", "Syntax Lens: Highlight any item to see plain explanation and exact shell-ready nft command.")))
	}

	return StylePaneBlurred.Width(boxW - 2).Height(innerH).Render(FitPaneContent(lines, innerW, innerH))
}

func (a *AppModel) visibleRules(c *model.Chain) []*model.Rule {
	if c == nil {
		return nil
	}
	q := strings.ToLower(strings.TrimSpace(a.filterQuery))
	if q == "" {
		return c.Rules
	}
	var out []*model.Rule
	for _, r := range c.Rules {
		hay := strings.ToLower(strings.Join([]string{
			strconv.Itoa(r.Handle),
			string(r.Verdict),
			r.Protocol,
			r.DstPorts,
			r.SrcPorts,
			r.SrcAddr,
			r.DstAddr,
			r.InIfaces,
			r.OutIfaces,
			r.NATTarget,
			r.JumpTarget,
			r.Comment,
			r.RawExpr,
		}, " "))
		if strings.Contains(hay, q) {
			out = append(out, r)
		}
	}
	return out
}

func formatRuleProtoPort(r *model.Rule) string {
	p := strings.ToUpper(r.Protocol)
	if p == "" && r.DstPorts == "" && r.SrcPorts == "" {
		return "ALL"
	}
	if r.DstPorts != "" {
		if p == "" {
			p = "TCP"
		}
		return fmt.Sprintf("%s :%s", p, strings.ReplaceAll(r.DstPorts, " ", ""))
	}
	if r.SrcPorts != "" {
		return fmt.Sprintf("%s sport:%s", p, strings.ReplaceAll(r.SrcPorts, " ", ""))
	}
	if r.ICMPType != "" {
		return fmt.Sprintf("%s(%s)", p, r.ICMPType)
	}
	return p
}

func formatRuleAddrFlow(r *model.Rule) string {
	src := r.SrcAddr
	if src == "" {
		src = "*"
	}
	dst := r.DstAddr
	if r.NATTarget != "" {
		dst = "=>" + r.NATTarget
	} else if r.JumpTarget != "" {
		dst = "->" + r.JumpTarget
	} else if dst == "" {
		dst = "*"
	}
	if src == "*" && dst == "*" {
		return "any → any"
	}
	return fmt.Sprintf("%s → %s", src, dst)
}

func formatRuleIfaceCT(r *model.Rule) string {
	var parts []string
	if r.InIfaces != "" {
		parts = append(parts, "in:"+r.InIfaces)
	}
	if r.OutIfaces != "" {
		parts = append(parts, "out:"+r.OutIfaces)
	}
	if len(r.CTStates) > 0 {
		var short []string
		for _, s := range r.CTStates {
			switch s {
			case "established":
				short = append(short, "est")
			case "related":
				short = append(short, "rel")
			default:
				short = append(short, s)
			}
		}
		parts = append(parts, strings.Join(short, ","))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}
