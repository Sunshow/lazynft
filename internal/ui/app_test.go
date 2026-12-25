package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/sunshow/lazynft/internal/backend"
	"github.com/sunshow/lazynft/internal/model"
)

func keyRunes(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func TestAppEndToEndInteractionAndViews(t *testing.T) {
	sb := backend.NewSandboxBackend(model.NewDemoRuleset(), "")
	rs, _ := sb.LoadRuleset(nil)
	app := NewAppModel(sb, rs, "startup ok", "cn")

	// Test multiple terminal dimensions (compact SSH 80x24 and standard 120x36)
	for _, sz := range [][2]int{{80, 24}, {120, 36}} {
		_, _ = app.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		for tab := '1'; tab <= '4'; tab++ {
			_, _ = app.Update(keyRunes(string(tab)))
			v := app.View()
			if strings.TrimSpace(v) == "" {
				t.Fatalf("empty view on tab %c at %dx%d", tab, sz[0], sz[1])
			}
		}
	}

	// Switch back to Tab 1 (Explorer)
	_, _ = app.Update(keyRunes("1"))

	// 1. Open Visual Rule Builder with 'a', enter port "9090", stage via Ctrl+S
	_, _ = app.Update(keyRunes("a"))
	if app.ruleModal == nil {
		t.Fatalf("expected ruleModal to open on 'a'")
	}
	if !strings.Contains(app.View(), "可视化规则构建器") {
		t.Fatalf("expected Rule Builder modal in View()")
	}
	// Tab once from Proto -> DstPorts, type "9090"
	_, _ = app.Update(tea.KeyMsg{Type: tea.KeyTab})
	for _, ch := range "9090" {
		_, _ = app.Update(keyRunes(string(ch)))
	}
	_, _ = app.Update(tea.KeyMsg{Type: tea.KeyCtrlS})
	if app.ruleModal != nil {
		t.Fatalf("expected ruleModal to close after valid Ctrl+S, err=%s", app.ruleModal.ErrMsg)
	}
	if len(app.stagedOps) != 1 {
		t.Fatalf("expected 1 staged op, got %d", len(app.stagedOps))
	}

	// Verify effectiveRS immediately contains port 9090
	inChain := app.effectiveRS.FindTable(model.FamilyInet, "filter").FindChain("input")
	found9090 := false
	for _, r := range inChain.Rules {
		if r.DstPorts == "9090" {
			found9090 = true
			break
		}
	}
	if !found9090 {
		t.Fatalf("expected newly staged rule (dport 9090) in effectiveRS preview")
	}

	// 2. Undo via 'u'
	_, _ = app.Update(keyRunes("u"))
	if len(app.stagedOps) != 0 {
		t.Fatalf("expected 0 staged ops after undo, got %d", len(app.stagedOps))
	}

	// 3. Test Quick Wizard (Tab 2): select Port Forward wizard, stage via Ctrl+S, Dry-Run ('c'), Apply ('S')
	_, _ = app.Update(keyRunes("2"))
	// Move down to Port Forward (index 3)
	for i := 0; i < 3; i++ {
		_, _ = app.Update(keyRunes("j"))
	}
	_, _ = app.Update(tea.KeyMsg{Type: tea.KeyEnter}) // Focus form
	_, _ = app.Update(tea.KeyMsg{Type: tea.KeyCtrlS}) // Stage with defaults (:8080 -> 192.168.1.50:80)
	if len(app.stagedOps) != 1 {
		t.Fatalf("expected wizard to stage 1 batch op, got %d (err=%s)", len(app.stagedOps), app.wizardErr)
	}

	// Run dry-run ('c')
	_, cmd := app.Update(keyRunes("c"))
	if cmd != nil {
		msg := cmd()
		_, _ = app.Update(msg)
	}
	if app.dryRunIsErr {
		t.Fatalf("expected dry-run success, got: %s", app.dryRunStatus)
	}

	// Apply ('S') in Sandbox mode
	_, applyCmd := app.Update(keyRunes("S"))
	if applyCmd != nil {
		msg := applyCmd()
		_, _ = app.Update(msg)
	}
	if len(app.stagedOps) != 0 {
		t.Fatalf("expected stagedOps cleared after apply, got %d", len(app.stagedOps))
	}

	// 4. Test Language toggle ('L'), Help ('?'), Object Modal ('n'), Connect Modal ('C'), Cheat Sheet ('4' -> 'm')
	_, _ = app.Update(keyRunes("L"))
	if app.lang != "en" {
		t.Fatalf("expected lang=en after 'L'")
	}
	_, _ = app.Update(keyRunes("?"))
	if !app.showHelp || !strings.Contains(app.View(), "Keyboard Shortcuts") {
		t.Fatalf("expected English help overlay")
	}
	_, _ = app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	_, _ = app.Update(keyRunes("1"))
	_, _ = app.Update(keyRunes("n"))
	if app.objModal == nil {
		t.Fatalf("expected objModal on 'n'")
	}
	_, _ = app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	_, _ = app.Update(keyRunes("C"))
	if app.connModal == nil {
		t.Fatalf("expected connModal on 'C'")
	}
	_, _ = app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	_, _ = app.Update(keyRunes("4"))
	_, _ = app.Update(keyRunes("m"))
	if app.scriptSubMode != 1 || !strings.Contains(app.View(), "Packet Flow") {
		t.Fatalf("expected cheat sheet sub-view in Tab 4")
	}
}

func TestLayoutBoundsNeverOverflow(t *testing.T) {
	sb := backend.NewSandboxBackend(model.NewDemoRuleset(), "")
	rs, _ := sb.LoadRuleset(nil)

	for _, lang := range []string{"cn", "en"} {
		app := NewAppModel(sb, rs, "ready", lang)
		for _, sz := range [][2]int{{90, 26}, {120, 36}, {160, 48}} {
			w, h := sz[0], sz[1]
			_, _ = app.Update(tea.WindowSizeMsg{Width: w, Height: h})
			for _, tab := range []string{"1", "2", "3", "4"} {
				_, _ = app.Update(keyRunes(tab))
				out := app.View()
				lines := strings.Split(out, "\n")
				if len(lines) > h+1 {
					t.Fatalf("lang=%s tab=%s at %dx%d produced %d lines (exceeds height %d)", lang, tab, w, h, len(lines), h)
				}
			}
		}
	}
}

