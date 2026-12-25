package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

func (a *AppModel) renderScriptAndCheatView(bodyW, bodyH int) string {
	innerW := bodyW - 4
	innerH := bodyH - 2
	if innerH < 8 {
		innerH = 8
	}

	var lines []string
	subTabs := []string{
		T(a.lang, "全量 /etc/nftables.conf 脚本预览 ([y]复制 / [w]导出文件)", "Full /etc/nftables.conf Script ([y]Copy / [w]Export)"),
		T(a.lang, "iptables -> nft 对照速查手册 & 钩子流向图", "iptables -> nft Cheat Sheet & Hook Flow"),
	}
	var tabHeader []string
	for i, lbl := range subTabs {
		if i == a.scriptSubMode {
			tabHeader = append(tabHeader, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#0284C7")).Padding(0, 1).Render(lbl))
		} else {
			tabHeader = append(tabHeader, StyleSubtle.Render(lbl))
		}
	}
	lines = append(lines, strings.Join(tabHeader, "   ")+"   "+StyleSubtle.Render(T(a.lang, "([Tab / m] 切换子视图)", "([Tab / m] Switch Sub-View)")))
	lines = append(lines, "")

	if a.scriptSubMode == 0 {
		script := a.effectiveRS.RenderDeclarativeScript(true)
		rawLines := strings.Split(strings.TrimRight(script, "\n"), "\n")

		visible := innerH - 2
		if a.scriptScroll > len(rawLines)-visible {
			a.scriptScroll = len(rawLines) - visible
		}
		if a.scriptScroll < 0 {
			a.scriptScroll = 0
		}

		end := a.scriptScroll + visible
		if end > len(rawLines) {
			end = len(rawLines)
		}
		for i := a.scriptScroll; i < end; i++ {
			ln := strings.ReplaceAll(rawLines[i], "\t", "    ")
			num := StyleSubtle.Render(fmt.Sprintf("%3d │ ", i+1))
			styled := highlightNFTScriptLine(TruncateWidth(ln, innerW-7))
			lines = append(lines, num+styled)
		}
	} else {
		// Packet flow & priorities banner
		for _, dl := range strings.Split(HookFlowDiagram(a.lang), "\n") {
			lines = append(lines, StyleAccentBold.Render(TruncateWidth(dl, innerW)))
		}
		lines = append(lines, StyleSubtle.Render(strings.Repeat("─", innerW)))

		entries := AllCheatSheetEntries()
		if a.cheatCursor >= len(entries) {
			a.cheatCursor = len(entries) - 1
		}
		if a.cheatCursor < 0 {
			a.cheatCursor = 0
		}

		// Detail box for selected cheat sheet item (4 lines) + scrollable list above
		listH := innerH - len(lines) - 5
		if listH < 3 {
			listH = 3
		}
		start := 0
		if a.cheatCursor >= listH {
			start = a.cheatCursor - listH + 1
		}
		end := start + listH
		if end > len(entries) {
			end = len(entries)
		}

		for i := start; i < end; i++ {
			e := entries[i]
			cat := fmt.Sprintf("[%s]", T(a.lang, e.CategoryCN, e.CategoryEN))
			prefix := "  "
			if i == a.cheatCursor {
				prefix = "> "
			}
			row := PadRight(fmt.Sprintf("%s%-14s %s", prefix, cat, T(a.lang, e.TitleCN, e.TitleEN)), innerW)
			if i == a.cheatCursor {
				row = StyleSelectedRow.Render(row)
			}
			lines = append(lines, row)
		}

		sel := entries[a.cheatCursor]
		lines = append(lines, StyleSubtle.Render(strings.Repeat("─", innerW)))
		lines = append(lines, StyleSubtle.Render(TruncateWidth("旧版对比 (iptables/ipset): "+sel.LegacyCmd, innerW)))
		lines = append(lines, StyleAccentBold.Render("nft 命令 ([y]复制): ")+StyleCodePreview.Render(TruncateWidth(sel.NFTCmd, innerW-20)))
		lines = append(lines, StyleWarning.Render(T(a.lang, "说明: ", "Note: ")+TruncateWidth(T(a.lang, sel.NoteCN, sel.NoteEN), innerW-6)))
	}

	return StylePaneFocused.Width(bodyW - 2).Height(innerH).Render(FitPaneContent(lines, innerW, innerH))
}

func highlightNFTScriptLine(ln string) string {
	trimmed := strings.TrimSpace(ln)
	if strings.HasPrefix(trimmed, "#") {
		return StyleSubtle.Render(ln)
	}
	if strings.HasPrefix(trimmed, "table ") || strings.HasPrefix(trimmed, "flush ") {
		return StyleTitle.Render(ln)
	}
	if strings.HasPrefix(trimmed, "chain ") || strings.HasPrefix(trimmed, "set ") || trimmed == "}" {
		return StyleAccentBold.Render(ln)
	}
	if strings.HasPrefix(trimmed, "type ") || strings.HasPrefix(trimmed, "flags ") || strings.HasPrefix(trimmed, "elements ") {
		return lipgloss.NewStyle().Foreground(ColPurple).Render(ln)
	}
	return StyleCodePreview.Render(ln)
}
