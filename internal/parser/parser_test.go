package parser

import (
	"testing"

	"github.com/sunshow/lazynft/internal/model"
)

func TestParseRealNFTJSON(t *testing.T) {
	sample := `{
  "nftables": [
    { "metainfo": { "version": "1.0.9", "release_name": "Old Doc Yak", "json_schema_version": 1 } },
    { "table": { "family": "inet", "name": "filter", "handle": 1 } },
    {
      "set": {
        "family": "inet",
        "table": "filter",
        "name": "blacklist",
        "handle": 10,
        "type": "ipv4_addr",
        "flags": ["interval", "timeout"],
        "timeout": 3600,
        "elem": [
          { "elem": { "val": "198.51.100.9", "timeout": 1800, "expires": 1200, "comment": "attacker" } },
          { "prefix": { "addr": "203.0.113.0", "len": 24 } }
        ]
      }
    },
    {
      "chain": {
        "family": "inet",
        "table": "filter",
        "name": "input",
        "handle": 2,
        "type": "filter",
        "hook": "input",
        "prio": 0,
        "policy": "drop"
      }
    },
    {
      "rule": {
        "family": "inet",
        "table": "filter",
        "chain": "input",
        "handle": 15,
        "comment": "Allow web ports",
        "expr": [
          { "match": { "op": "==", "left": { "payload": { "protocol": "ip", "field": "saddr" } }, "right": { "prefix": { "addr": "10.0.0.0", "len": 8 } } } },
          { "match": { "op": "==", "left": { "payload": { "protocol": "tcp", "field": "dport" } }, "right": { "set": [80, 443] } } },
          { "match": { "op": "==", "left": { "ct": { "key": "state" } }, "right": ["established", "related"] } },
          { "counter": { "packets": 420, "bytes": 65536 } },
          { "accept": null }
        ]
      }
    }
  ]
}`

	rs, err := ParseJSON([]byte(sample))
	if err != nil {
		t.Fatalf("ParseJSON failed: %v", err)
	}
	if rs.Version != "1.0.9" {
		t.Fatalf("unexpected version: %s", rs.Version)
	}
	tbl := rs.FindTable(model.FamilyInet, "filter")
	if tbl == nil {
		t.Fatalf("table inet filter not found")
	}
	set := tbl.FindSet("blacklist")
	if set == nil || len(set.Elements) != 2 || set.Timeout != "1h" {
		t.Fatalf("unexpected set parsed: %+v", set)
	}
	if set.Elements[1].Value != "203.0.113.0/24" {
		t.Fatalf("expected CIDR element 203.0.113.0/24, got %s", set.Elements[1].Value)
	}

	ch := tbl.FindChain("input")
	if ch == nil || ch.Policy != model.PolicyDrop || len(ch.Rules) != 1 {
		t.Fatalf("unexpected chain parsed: %+v", ch)
	}
	r := ch.Rules[0]
	if r.IsRawOnly {
		t.Fatalf("expected structured rule, got IsRawOnly=true (%s)", r.RawExpr)
	}
	if r.SrcAddr != "10.0.0.0/8" || r.DstPorts != "80, 443" || r.Verdict != model.VerdictAccept || r.Counter == nil || r.Counter.Packets != 420 {
		t.Fatalf("unexpected rule fields: %+v", r)
	}
}

func TestDeclarativeRoundTripParseText(t *testing.T) {
	demo := model.NewDemoRuleset()
	script := demo.RenderDeclarativeScript(true)

	parsed, err := ParseText(script)
	if err != nil {
		t.Fatalf("ParseText on rendered script failed: %v\nscript:\n%s", err, script)
	}
	if len(parsed.Tables) != len(demo.Tables) {
		t.Fatalf("table count mismatch: got %d, want %d", len(parsed.Tables), len(demo.Tables))
	}
	ft := parsed.FindTable(model.FamilyInet, "filter")
	if ft == nil || len(ft.Sets) != 2 {
		t.Fatalf("expected 2 sets in inet filter, got %+v", ft)
	}
	inChain := ft.FindChain("input")
	if inChain == nil || len(inChain.Rules) != 7 || inChain.Policy != model.PolicyDrop {
		t.Fatalf("unexpected input chain after round-trip: %+v", inChain)
	}
}
