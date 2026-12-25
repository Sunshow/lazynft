package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/mattn/go-runewidth"
	"github.com/sunshow/lazynft/internal/model"
)

const StagedVirtualHandleMin = 100000

// Adaptive color palette that looks crisp on both dark and light terminals.
var (
	ColPrimary   = lipgloss.AdaptiveColor{Light: "#4338CA", Dark: "#818CF8"} // Indigo
	ColAccent    = lipgloss.AdaptiveColor{Light: "#0284C7", Dark: "#38BDF8"} // Sky cyan
	ColSuccess   = lipgloss.AdaptiveColor{Light: "#15803D", Dark: "#4ADE80"} // Emerald green
	ColDanger    = lipgloss.AdaptiveColor{Light: "#B91C1C", Dark: "#F87171"} // Coral red
	ColWarning   = lipgloss.AdaptiveColor{Light: "#B45309", Dark: "#FBBF24"} // Amber
	ColPurple    = lipgloss.AdaptiveColor{Light: "#7E22CE", Dark: "#C084FC"} // Purple
	ColText      = lipgloss.AdaptiveColor{Light: "#1E293B", Dark: "#E2E8F0"}
	ColSubtle    = lipgloss.AdaptiveColor{Light: "#64748B", Dark: "#94A3B8"}
	ColMuted     = lipgloss.AdaptiveColor{Light: "#94A3B8", Dark: "#475569"}
	ColSurfaceBg = lipgloss.AdaptiveColor{Light: "#E2E8F0", Dark: "#1E293B"}
	ColSelectBg  = lipgloss.AdaptiveColor{Light: "#DBEAFE", Dark: "#1E3A5F"}

	StyleAppLogo = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#FFFFFF")).
			Background(lipgloss.Color("#4F46E5")).
			Padding(0, 1)

	StyleModeLocal = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#052E16")).
			Background(lipgloss.Color("#4ADE80")).
			Padding(0, 1)

	StyleModeSSH = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#FFFFFF")).
			Background(lipgloss.Color("#9333EA")).
			Padding(0, 1)

	StyleModeSandbox = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("#422006")).
				Background(lipgloss.Color("#FBBF24")).
				Padding(0, 1)

	StylePendingBadge = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("#FFFFFF")).
				Background(lipgloss.Color("#EA580C")).
				Padding(0, 1)

	StyleCleanBadge = lipgloss.NewStyle().
			Foreground(ColSuccess).
			Padding(0, 1)

	StyleTabActive = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColAccent).
			Underline(true).
			Padding(0, 1)

	StyleTabInactive = lipgloss.NewStyle().
				Foreground(ColSubtle).
				Padding(0, 1)

	StylePaneFocused = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(ColAccent).
				Padding(0, 1)

	StylePaneBlurred = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(ColMuted).
				Padding(0, 1)

	StyleModalBox = lipgloss.NewStyle().
			Border(lipgloss.DoubleBorder()).
			BorderForeground(ColPrimary).
			Padding(1, 2)

	StyleTitle = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColPrimary)

	StyleAccentBold = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColAccent)

	StyleSubtle = lipgloss.NewStyle().
			Foreground(ColSubtle)

	StyleSelectedRow = lipgloss.NewStyle().
				Bold(true).
				Foreground(ColText).
				Background(ColSelectBg)

	StyleKeyHint = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColAccent)

	StyleCodePreview = lipgloss.NewStyle().
				Foreground(ColSuccess)

	StyleError = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColDanger)

	StyleWarning = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColWarning)
)

// DisplayWidth measures terminal column width accurately for CJK characters and ASCII (plain text without ANSI).
func DisplayWidth(s string) int {
	return runewidth.StringWidth(s)
}

// TruncateWidth truncates plain text to fit within maxCols display columns, appending "…" if truncated.
func TruncateWidth(s string, maxCols int) string {
	if maxCols <= 0 {
		return ""
	}
	if runewidth.StringWidth(s) <= maxCols {
		return s
	}
	if maxCols <= 1 {
		return "…"
	}
	return runewidth.Truncate(s, maxCols, "…")
}

// PadRight truncates or pads plain text with spaces to exact `cols` display columns.
func PadRight(s string, cols int) string {
	if cols <= 0 {
		return ""
	}
	t := TruncateWidth(s, cols)
	w := runewidth.StringWidth(t)
	if w < cols {
		return t + strings.Repeat(" ", cols-w)
	}
	return t
}

// PadLeft truncates or left-pads plain text to exact `cols` display columns.
func PadLeft(s string, cols int) string {
	if cols <= 0 {
		return ""
	}
	t := TruncateWidth(s, cols)
	w := runewidth.StringWidth(t)
	if w < cols {
		return strings.Repeat(" ", cols-w) + t
	}
	return t
}

// ClampANSILine safely truncates an ANSI-styled string to fit within `maxCols` visual columns without breaking escape sequences.
func ClampANSILine(s string, maxCols int) string {
	if maxCols <= 0 {
		return ""
	}
	if ansi.StringWidth(s) <= maxCols {
		return s
	}
	return ansi.Truncate(s, maxCols, "…")
}

// FitPaneContent ensures every line (including embedded newlines) fits within `innerW` visual columns
// and pads/slices the output to exact `innerH` lines so Lipgloss borders never wrap or overflow terminal height.
func FitPaneContent(lines []string, innerW, innerH int) string {
	if innerH <= 0 {
		return ""
	}
	flat := make([]string, 0, innerH)
	for _, raw := range lines {
		for _, sub := range strings.Split(raw, "\n") {
			flat = append(flat, ClampANSILine(sub, innerW))
			if len(flat) >= innerH {
				break
			}
		}
		if len(flat) >= innerH {
			break
		}
	}
	for len(flat) < innerH {
		flat = append(flat, "")
	}
	return strings.Join(flat[:innerH], "\n")
}

// RenderVerdictBadge returns a fixed-width styled badge for a rule verdict (`cols` display width).
func RenderVerdictBadge(v model.Verdict, cols int) string {
	label := strings.ToUpper(string(v))
	if label == "" {
		label = "COUNT"
	}
	if label == "MASQUERADE" {
		label = "MASQ"
	} else if label == "REDIRECT" {
		label = "REDIR"
	}
	padded := PadRight(label, cols)

	switch v {
	case model.VerdictAccept:
		return lipgloss.NewStyle().Bold(true).Foreground(ColSuccess).Render(padded)
	case model.VerdictDrop:
		return lipgloss.NewStyle().Bold(true).Foreground(ColDanger).Render(padded)
	case model.VerdictReject:
		return lipgloss.NewStyle().Bold(true).Foreground(ColWarning).Render(padded)
	case model.VerdictDNAT, model.VerdictSNAT, model.VerdictMasquerade, model.VerdictRedirect:
		return lipgloss.NewStyle().Bold(true).Foreground(ColAccent).Render(padded)
	case model.VerdictJump, model.VerdictGoto, model.VerdictReturn:
		return lipgloss.NewStyle().Bold(true).Foreground(ColPurple).Render(padded)
	default:
		return lipgloss.NewStyle().Foreground(ColSubtle).Render(padded)
	}
}
