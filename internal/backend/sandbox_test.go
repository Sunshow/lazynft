package backend

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sunshow/lazynft/internal/model"
)

func TestSandboxTransactionAndFileRoundTrip(t *testing.T) {
	ctx := context.Background()
	sb := NewSandboxBackend(&model.Ruleset{Tables: []*model.Table{}}, "")

	// Apply Web Server baseline wizard + Port Forward wizard
	op1, err := model.BuildWizardCommands(model.WizardTplWebServer, map[string]string{
		"ssh_port":  "2222",
		"web_ports": "80, 443",
		"table":     "filter",
	}, nil)
	if err != nil {
		t.Fatalf("BuildWizardCommands web failed: %v", err)
	}
	if err := sb.ValidateCommands(ctx, op1.Commands); err != nil {
		t.Fatalf("ValidateCommands failed: %v", err)
	}
	if err := sb.ApplyCommands(ctx, op1.Commands); err != nil {
		t.Fatalf("ApplyCommands failed: %v", err)
	}

	op2, err := model.BuildWizardCommands(model.WizardPortForward, map[string]string{
		"listen_port": "8080",
		"target":      "192.168.1.50:80",
		"proto":       "tcp",
		"masq":        "yes",
	}, nil)
	if err != nil {
		t.Fatalf("BuildWizardCommands port_forward failed: %v", err)
	}
	if err := sb.ApplyCommands(ctx, op2.Commands); err != nil {
		t.Fatalf("ApplyCommands port_forward failed: %v", err)
	}

	rs, err := sb.LoadRuleset(ctx)
	if err != nil {
		t.Fatalf("LoadRuleset failed: %v", err)
	}
	if len(rs.Tables) != 2 {
		t.Fatalf("expected 2 tables (inet filter + ip nat), got %d", len(rs.Tables))
	}

	// Export declarative script & reload via NewSandboxFromFile
	tmpFile := filepath.Join(t.TempDir(), "nftables.conf")
	script := rs.RenderDeclarativeScript(true)
	if err := os.WriteFile(tmpFile, []byte(script), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	sb2, err := NewSandboxFromFile(tmpFile)
	if err != nil {
		t.Fatalf("NewSandboxFromFile failed: %v\nscript:\n%s", err, script)
	}
	rs2, _ := sb2.LoadRuleset(ctx)
	if len(rs2.Tables) != 2 {
		t.Fatalf("reloaded ruleset table count = %d, want 2", len(rs2.Tables))
	}
}
