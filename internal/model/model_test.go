package model

import (
	"strings"
	"testing"
)

func TestRenderRuleExprAndQuoting(t *testing.T) {
	tbl := &Table{
		Family: FamilyInet,
		Name:   "filter",
		Sets: []*Set{
			{Name: "v6_block", KeyType: "ipv6_addr"},
		},
	}

	// 1. Multi-port TCP + CT state + Counter + Comment
	r1 := &Rule{
		Family:     FamilyInet,
		Table:      "filter",
		Chain:      "input",
		SrcAddr:    "10.0.0.0/8",
		Protocol:   "tcp",
		DstPorts:   "80, 443",
		CTStates:   []string{"new"},
		HasCounter: true,
		Verdict:    VerdictAccept,
		Comment:    "Allow internal web",
	}
	got1 := r1.RenderAddCommand("add", 0, tbl)
	want1 := `add rule inet filter input ip saddr 10.0.0.0/8 tcp dport { 80, 443 } ct state new counter accept comment "Allow internal web"`
	if got1 != want1 {
		t.Fatalf("r1 mismatch:\ngot:  %s\nwant: %s", got1, want1)
	}
	quoted := ShellQuoteNFT(got1, true)
	if !strings.HasPrefix(quoted, "sudo nft '") {
		t.Fatalf("expected shell single-quoting for braces, got: %s", quoted)
	}

	// 2. TCP+UDP dual protocol transport header (`th dport`)
	r2 := &Rule{
		Family:   FamilyInet,
		Table:    "filter",
		Chain:    "input",
		Protocol: "tcp+udp",
		DstPorts: "53, 853",
		Verdict:  VerdictAccept,
	}
	got2 := r2.RenderRuleExpr(tbl)
	want2 := `meta l4proto { tcp, udp } th dport { 53, 853 } accept`
	if got2 != want2 {
		t.Fatalf("r2 mismatch:\ngot:  %s\nwant: %s", got2, want2)
	}

	// 3. IPv6 named set detection in inet table
	r3 := &Rule{
		Family:  FamilyInet,
		Table:   "filter",
		Chain:   "input",
		SrcAddr: "@v6_block",
		Verdict: VerdictDrop,
	}
	got3 := r3.RenderRuleExpr(tbl)
	want3 := `ip6 saddr @v6_block drop`
	if got3 != want3 {
		t.Fatalf("r3 mismatch:\ngot:  %s\nwant: %s", got3, want3)
	}

	// 4. DNAT in inet table adds `ip` family qualifier
	r4 := &Rule{
		Family:    FamilyInet,
		Table:     "nat",
		Chain:     "prerouting",
		Protocol:  "tcp",
		DstPorts:  "8080",
		Verdict:   VerdictDNAT,
		NATTarget: "192.168.1.20:80",
	}
	got4 := r4.RenderRuleExpr(nil)
	want4 := `tcp dport 8080 dnat ip to 192.168.1.20:80`
	if got4 != want4 {
		t.Fatalf("r4 mismatch:\ngot:  %s\nwant: %s", got4, want4)
	}
}

func TestChainAndSetRendering(t *testing.T) {
	c := &Chain{
		Family:   FamilyInet,
		Table:    "filter",
		Name:     "input",
		Type:     ChainTypeFilter,
		Hook:     HookInput,
		Priority: 0,
		Policy:   PolicyDrop,
	}
	gotC := c.RenderAddChainCommand()
	wantC := "add chain inet filter input { type filter hook input priority 0; policy drop; }"
	if gotC != wantC {
		t.Fatalf("chain render mismatch:\ngot:  %s\nwant: %s", gotC, wantC)
	}

	// NAT chains must omit policy drop even if accidentally set
	natC := &Chain{
		Family:   FamilyIP,
		Table:    "nat",
		Name:     "prerouting",
		Type:     ChainTypeNAT,
		Hook:     HookPrerouting,
		Priority: -100,
		Policy:   PolicyDrop,
	}
	if strings.Contains(natC.RenderAddChainCommand(), "policy") {
		t.Fatalf("NAT chain must not include policy clause: %s", natC.RenderAddChainCommand())
	}

	s := &Set{
		Family:  FamilyInet,
		Table:   "filter",
		Name:    "blacklist",
		KeyType: "ipv4_addr",
		Flags:   []string{"interval", "timeout"},
		Timeout: "1h",
	}
	gotS := s.RenderAddSetCommand()
	wantS := "add set inet filter blacklist { type ipv4_addr; flags interval, timeout; timeout 1h; }"
	if gotS != wantS {
		t.Fatalf("set render mismatch:\ngot:  %s\nwant: %s", gotS, wantS)
	}
}

func TestAllWizardsGenerateValidCommands(t *testing.T) {
	rs := NewDemoRuleset()
	for _, w := range AllWizards() {
		vals := map[string]string{}
		for _, f := range w.Fields {
			vals[f.Key] = f.DefaultValue
		}
		op, err := BuildWizardCommands(w.ID, vals, rs)
		if err != nil {
			t.Fatalf("wizard %s failed with default values: %v", w.ID, err)
		}
		if len(op.Commands) == 0 {
			t.Fatalf("wizard %s returned empty commands", w.ID)
		}
	}
}
