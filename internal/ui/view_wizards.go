package ui

import (
	"fmt"

	"github.com/charmbracelet/lipgloss"
	"github.com/sunshow/lazynft/internal/model"
)

func (a *AppModel) loadWizardFields() {
	if a.wizardCursor < 0 || a.wizardCursor >= len(a.wizards) {
		return
	}
	w := a.wizards[a.wizardCursor]
	a.wizardInputs = nil
	a.wizardOptIdx = make([]int, len(w.Fields))
	a.wizardFieldIdx = 0
	a.wizardErr = ""

	for i, f := range w.Fields {
		ti := newInput(f.Placeholder, f.DefaultValue, 44)
		if len(f.Options) > 0 {
			for oi, opt := range f.Options {
				if opt == f.DefaultValue {
					a.wizardOptIdx[i] = oi
					break
				}
			}
		}
		a.wizardInputs = append(a.wizardInputs, ti)
	}
	a.syncWizardFocus()
}

func (a *AppModel) syncWizardFocus() {
	for i := range a.wizardInputs {
		a.wizardInputs[i].Blur()
		if a.wizardPaneFocus == 1 && i == a.wizardFieldIdx {
			w := a.wizards[a.wizardCursor]
			if i < len(w.Fields) && len(w.Fields[i].Options) == 0 {
				a.wizardInputs[i].Focus()
			}
		}
	}
}

func (a *AppModel) currentWizardValues() map[string]string {
	vals := map[string]string{}
	if a.wizardCursor < 0 || a.wizardCursor >= len(a.wizards) {
		return vals
	}
	w := a.wizards[a.wizardCursor]
	for i, f := range w.Fields {
		if len(f.Options) > 0 {
			idx := a.wizardOptIdx[i]
			if idx >= 0 && idx < len(f.Options) {
				vals[f.Key] = f.Options[idx]
			}
		} else if i < len(a.wizardInputs) {
			vals[f.Key] = a.wizardInputs[i].Value()
		}
	}
	return vals
}

func (a *AppModel) renderWizardsView(bodyW, bodyH int) string {
	leftW := 42
	if bodyW < 95 {
		leftW = 34
	}
	rightW := bodyW - leftW - 1
	innerH := bodyH - 2
	if innerH < 8 {
		innerH = 8
	}

	// Left Pane: Wizard catalog
	var leftLines []string
	leftInnerW := leftW - 4
	leftLines = append(leftLines, StyleTitle.Render(TruncateWidth(T(a.lang, "⚡ 零语法场景向导与安全模板", "⚡ Zero-Syntax Scenario Wizards"), leftInnerW)))
	leftLines = append(leftLines, StyleSubtle.Render(TruncateWidth(T(a.lang, "[↑/↓] 选择场景   [Enter / →] 填写参数", "[↑/↓] Select   [Enter / →] Configure"), leftInnerW)))
	leftLines = append(leftLines, "")

	printedTplHeader := false
	for i, w := range a.wizards {
		if w.Category == "template" && !printedTplHeader {
			printedTplHeader = true
			leftLines = append(leftLines, StyleSubtle.Render(TruncateWidth(T(a.lang, "── 一键防火墙安全基线模板 ──", "── Full Firewall Baseline Templates ──"), leftInnerW)))
		}
		label := fmt.Sprintf("%s %s", w.Icon, T(a.lang, w.TitleCN, w.TitleEN))
		row := PadRight(label, leftInnerW)
		if i == a.wizardCursor {
			row = StyleSelectedRow.Render(row)
		}
		leftLines = append(leftLines, row)
	}
	leftStyle := StylePaneBlurred
	if a.wizardPaneFocus == 0 {
		leftStyle = StylePaneFocused
	}
	leftBox := leftStyle.Width(leftW - 2).Height(innerH).Render(FitPaneContent(leftLines, leftInnerW, innerH))

	// Right Pane: Interactive Form + Live Multi-Command Preview!
	rightInnerW := rightW - 4
	var rLines []string
	w := a.wizards[a.wizardCursor]

	rLines = append(rLines, StyleTitle.Render(w.Icon+" "+T(a.lang, w.TitleCN, w.TitleEN)))
	rLines = append(rLines, StyleSubtle.Render(TruncateWidth(T(a.lang, w.DescCN, w.DescEN), rightInnerW)))
	rLines = append(rLines, "")

	for i, f := range w.Fields {
		cur := "  "
		lblSt := StyleSubtle
		if a.wizardPaneFocus == 1 && a.wizardFieldIdx == i {
			cur = StyleAccentBold.Render("▸ ")
			lblSt = StyleAccentBold
		}
		lbl := PadRight(T(a.lang, f.LabelCN, f.LabelEN), 18)
		var valView string
		if len(f.Options) > 0 {
			valView = renderOptionChips(f.Options, f.Options, a.wizardOptIdx[i], a.wizardPaneFocus == 1 && a.wizardFieldIdx == i)
		} else if i < len(a.wizardInputs) {
			valView = a.wizardInputs[i].View()
		}
		rLines = append(rLines, cur+lblSt.Render(lbl)+" "+valView)
	}

	// Submit button
	submitIdx := len(w.Fields)
	btnStyle := lipgloss.NewStyle().Bold(true).Foreground(ColAccent)
	if a.wizardPaneFocus == 1 && a.wizardFieldIdx == submitIdx {
		btnStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#16A34A")).Padding(0, 2)
	}
	rLines = append(rLines, "")
	rLines = append(rLines, "  "+btnStyle.Render(T(a.lang, "✓ [Ctrl+S / Enter] 一键生成并加入待提交事务", "✓ [Ctrl+S / Enter] Generate & Stage Commands"))+
		"   "+StyleSubtle.Render(T(a.lang, "([Ctrl+Y] 直接复制全部命令)", "([Ctrl+Y] Copy All Commands)")))

	if a.wizardErr != "" {
		rLines = append(rLines, StyleError.Render("  ⚠ "+a.wizardErr))
	}

	// Live preview of generated nft commands!
	rLines = append(rLines, "")
	rLines = append(rLines, StyleAccentBold.Render(T(a.lang, "📜 实时生成的原子 nft 命令预览 (告别手写语法):", "📜 Live Generated Atomic nft Commands:")))
	previewOp, err := model.BuildWizardCommands(w.ID, a.currentWizardValues(), a.effectiveRS)
	if err != nil {
		rLines = append(rLines, StyleWarning.Render("  ("+err.Error()+")"))
	} else {
		if previewOp.RiskWarning != "" {
			rLines = append(rLines, StyleWarning.Render("  ⚠ "+TruncateWidth(previewOp.RiskWarning, rightInnerW-4)))
		}
		useSudo := a.backend.UseSudo()
		for _, cmd := range previewOp.Commands {
			if len(rLines) >= innerH {
				break
			}
			rLines = append(rLines, "  "+StyleCodePreview.Render(TruncateWidth(model.ShellQuoteNFT(cmd, useSudo), rightInnerW-2)))
		}
	}

	rightStyle := StylePaneBlurred
	if a.wizardPaneFocus == 1 {
		rightStyle = StylePaneFocused
	}
	rightBox := rightStyle.Width(rightW - 2).Height(innerH).Render(FitPaneContent(rLines, rightInnerW, innerH))

	return lipgloss.JoinHorizontal(lipgloss.Top, leftBox, " ", rightBox)
}
