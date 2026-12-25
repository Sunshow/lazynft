package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/sunshow/lazynft/internal/model"
)

func (a *AppModel) allStagedCommands() []string {
	var cmds []string
	for _, op := range a.stagedOps {
		cmds = append(cmds, op.Commands...)
	}
	return cmds
}

func (a *AppModel) renderStagedView(bodyW, bodyH int) string {
	leftW := bodyW * 46 / 100
	if leftW < 36 {
		leftW = 36
	}
	rightW := bodyW - leftW - 1
	innerH := bodyH - 2
	if innerH < 8 {
		innerH = 8
	}

	// Left Pane: Staged Operation Queue
	leftInnerW := leftW - 4
	var lLines []string
	lLines = append(lLines, StyleTitle.Render(TruncateWidth(
		fmt.Sprintf(T(a.lang, "待提交变更队列 (%d 项操作)", "Staged Transaction Queue (%d ops)"), len(a.stagedOps)),
		leftInnerW,
	)))

	rbStatus := StyleSubtle.Render(T(a.lang, "(沙盒模式立即内存生效)", "(Sandbox in-memory apply)"))
	if a.backend.SupportsRollback() {
		if a.useRollback {
			rbStatus = StyleCodePreview.Render(T(a.lang, "[R] 防失联 30s 自动回滚: 已开启 [ON]", "[R] 30s Deadman Rollback: ON"))
		} else {
			rbStatus = StyleWarning.Render(T(a.lang, "[R] 防失联 30s 自动回滚: 已关闭 [OFF]", "[R] 30s Deadman Rollback: OFF"))
		}
	}
	lLines = append(lLines, rbStatus)
	lLines = append(lLines, StyleSubtle.Render(TruncateWidth(T(a.lang, "[c] 语法预检  [S/Enter] 原子提交  [d/u] 撤销  [X] 清空", "[c] Dry-Run  [S/Enter] Apply  [d/u] Remove  [X] Clear All"), leftInnerW)))
	lLines = append(lLines, "")

	if len(a.stagedOps) == 0 {
		lLines = append(lLines, StyleSubtle.Render(T(a.lang, "当前没有待提交变更。", "No staged operations.")))
		lLines = append(lLines, StyleSubtle.Render(T(a.lang, "您在 [1] 规则浏览 或 [2] 快捷向导 中的所有增删改都会先安全汇集到这里，经一次原子事务提交生效！", "All edits in Explorer & Wizards stage here for safe atomic execution.")))
	} else {
		if a.stagedCursor >= len(a.stagedOps) {
			a.stagedCursor = len(a.stagedOps) - 1
		}
		if a.stagedCursor < 0 {
			a.stagedCursor = 0
		}
		visible := innerH - 6
		if visible < 2 {
			visible = 2
		}
		start := 0
		if a.stagedCursor >= visible {
			start = a.stagedCursor - visible + 1
		}
		end := start + visible
		if end > len(a.stagedOps) {
			end = len(a.stagedOps)
		}
		for i := start; i < end; i++ {
			op := a.stagedOps[i]
			prefix := fmt.Sprintf(" %d. ", i+1)
			if i == a.stagedCursor {
				prefix = fmt.Sprintf(">%d. ", i+1)
			}
			line := PadRight(prefix+op.Summary(a.lang), leftInnerW)
			if i == a.stagedCursor {
				line = StyleSelectedRow.Render(line)
			}
			lLines = append(lLines, line)
			if op.RiskWarning != "" && i == a.stagedCursor && len(lLines) < innerH-1 {
				lLines = append(lLines, StyleWarning.Render(TruncateWidth("   [!] "+op.RiskWarning, leftInnerW)))
			}
		}
	}

	if a.dryRunStatus != "" && len(lLines) < innerH {
		lLines = append(lLines, "")
		st := StyleCodePreview
		if a.dryRunIsErr {
			st = StyleError
		}
		for _, ln := range strings.Split(a.dryRunStatus, "\n") {
			if len(lLines) >= innerH {
				break
			}
			lLines = append(lLines, st.Render(TruncateWidth(ln, leftInnerW)))
		}
	}

	leftBox := StylePaneFocused.Width(leftW - 2).Height(innerH).Render(FitPaneContent(lLines, leftInnerW, innerH))

	// Right Pane: Exact `nft -f -` Atomic Transaction Script Preview
	rightInnerW := rightW - 4
	var rLines []string
	rLines = append(rLines, StyleTitle.Render(TruncateWidth(T(a.lang, "原子批处理事务脚本 (`nft -f -` Stdin 预览)", "Atomic Transaction Script (`nft -f -` Stdin)"), rightInnerW)))
	rLines = append(rLines, StyleSubtle.Render(TruncateWidth(T(a.lang, "以下所有指令将在单次 Netlink 原子事务中一并提交（要么全部成功，要么零改动回退）| 按 [y] 复制全部", "Executed as a single all-or-nothing kernel netlink transaction | [y] Copy All"), rightInnerW)))
	rLines = append(rLines, "")

	allCmds := a.allStagedCommands()
	if len(allCmds) == 0 {
		rLines = append(rLines, StyleSubtle.Render("# (队列为空 / Queue is clean)"))
	} else {
		for idx, cmd := range allCmds {
			if len(rLines) >= innerH {
				break
			}
			numStr := StyleSubtle.Render(fmt.Sprintf("%2d │ ", idx+1))
			rLines = append(rLines, numStr+StyleCodePreview.Render(TruncateWidth(cmd, rightInnerW-6)))
		}
	}

	// Highlight selected op's shell CLI equivalent at bottom
	if len(a.stagedOps) > 0 && a.stagedCursor >= 0 && a.stagedCursor < len(a.stagedOps) && len(rLines) < innerH-2 {
		rLines = append(rLines, "")
		rLines = append(rLines, StyleAccentBold.Render(T(a.lang, "当前选中项单条终端执行写法:", "Selected Op Standalone Shell CLI:")))
		for _, c := range a.stagedOps[a.stagedCursor].Commands {
			if len(rLines) >= innerH {
				break
			}
			rLines = append(rLines, "  "+TruncateWidth(model.ShellQuoteNFT(c, a.backend.UseSudo()), rightInnerW-2))
		}
	}

	rightBox := StylePaneBlurred.Width(rightW - 2).Height(innerH).Render(FitPaneContent(rLines, rightInnerW, innerH))

	return lipgloss.JoinHorizontal(lipgloss.Top, leftBox, " ", rightBox)
}
