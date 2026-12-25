package model

import (
	"fmt"
	"strings"
)

// Family represents an nftables address family.
type Family string

const (
	FamilyInet   Family = "inet"   // IPv4 + IPv6 dual-stack (recommended)
	FamilyIP     Family = "ip"     // IPv4 only
	FamilyIP6    Family = "ip6"    // IPv6 only
	FamilyARP    Family = "arp"    // ARP
	FamilyBridge Family = "bridge" // Ethernet bridge
	FamilyNetdev Family = "netdev" // Ingress/egress netdev
)

var AllFamilies = []Family{
	FamilyInet,
	FamilyIP,
	FamilyIP6,
	FamilyBridge,
	FamilyNetdev,
	FamilyARP,
}

// ChainType represents base chain types in nftables.
type ChainType string

const (
	ChainTypeNone   ChainType = "" // Regular (non-base) chain
	ChainTypeFilter ChainType = "filter"
	ChainTypeNAT    ChainType = "nat"
	ChainTypeRoute  ChainType = "route"
)

// ChainHook represents netfilter hooks.
type ChainHook string

const (
	HookNone        ChainHook = ""
	HookIngress     ChainHook = "ingress"
	HookPrerouting  ChainHook = "prerouting"
	HookInput       ChainHook = "input"
	HookForward     ChainHook = "forward"
	HookOutput      ChainHook = "output"
	HookPostrouting ChainHook = "postrouting"
	HookEgress      ChainHook = "egress"
)

// ChainPolicy represents a base chain's default verdict.
type ChainPolicy string

const (
	PolicyNone   ChainPolicy = ""
	PolicyAccept ChainPolicy = "accept"
	PolicyDrop   ChainPolicy = "drop"
)

// Verdict represents what a rule ultimately does with a matching packet.
type Verdict string

const (
	VerdictNone       Verdict = "" // Counter/log only (continue)
	VerdictAccept     Verdict = "accept"
	VerdictDrop       Verdict = "drop"
	VerdictReject     Verdict = "reject"
	VerdictReturn     Verdict = "return"
	VerdictJump       Verdict = "jump"
	VerdictGoto       Verdict = "goto"
	VerdictDNAT       Verdict = "dnat"
	VerdictSNAT       Verdict = "snat"
	VerdictMasquerade Verdict = "masquerade"
	VerdictRedirect   Verdict = "redirect"
)

// Ruleset holds the entire parsed or composed nftables hierarchy.
type Ruleset struct {
	Version string   `json:"version,omitempty"`
	Tables  []*Table `json:"tables"`
}

// Clone makes a deep copy of the Ruleset so sandbox previews and rollbacks never mutate state in-place.
func (rs *Ruleset) Clone() *Ruleset {
	if rs == nil {
		return &Ruleset{}
	}
	out := &Ruleset{
		Version: rs.Version,
		Tables:  make([]*Table, 0, len(rs.Tables)),
	}
	for _, t := range rs.Tables {
		tc := &Table{
			Family:  t.Family,
			Name:    t.Name,
			Handle:  t.Handle,
			Comment: t.Comment,
			Flags:   append([]string(nil), t.Flags...),
			Chains:  make([]*Chain, 0, len(t.Chains)),
			Sets:    make([]*Set, 0, len(t.Sets)),
		}
		for _, c := range t.Chains {
			cc := &Chain{
				Family:   c.Family,
				Table:    c.Table,
				Name:     c.Name,
				Handle:   c.Handle,
				Type:     c.Type,
				Hook:     c.Hook,
				Priority: c.Priority,
				Device:   c.Device,
				Policy:   c.Policy,
				Comment:  c.Comment,
				Rules:    make([]*Rule, 0, len(c.Rules)),
			}
			for _, r := range c.Rules {
				rc := *r
				rc.CTStates = append([]string(nil), r.CTStates...)
				if r.Counter != nil {
					cnt := *r.Counter
					rc.Counter = &cnt
				}
				cc.Rules = append(cc.Rules, &rc)
			}
			tc.Chains = append(tc.Chains, cc)
		}
		for _, s := range t.Sets {
			sc := &Set{
				Family:   s.Family,
				Table:    s.Table,
				Name:     s.Name,
				Handle:   s.Handle,
				KeyType:  s.KeyType,
				Flags:    append([]string(nil), s.Flags...),
				Timeout:  s.Timeout,
				MaxSize:  s.MaxSize,
				Comment:  s.Comment,
				IsDynamic: s.IsDynamic,
				Elements: make([]SetElement, len(s.Elements)),
			}
			copy(sc.Elements, s.Elements)
			tc.Sets = append(tc.Sets, sc)
		}
		out.Tables = append(out.Tables, tc)
	}
	return out
}

// FindTable locates a table by family and name.
func (rs *Ruleset) FindTable(family Family, name string) *Table {
	if rs == nil {
		return nil
	}
	for _, t := range rs.Tables {
		if t.Family == family && t.Name == name {
			return t
		}
	}
	return nil
}

// Table represents an nftables table (`table <family> <name>`).
type Table struct {
	Family  Family   `json:"family"`
	Name    string   `json:"name"`
	Handle  int      `json:"handle,omitempty"`
	Flags   []string `json:"flags,omitempty"`
	Comment string   `json:"comment,omitempty"`
	Chains  []*Chain `json:"chains"`
	Sets    []*Set   `json:"sets"`
}

func (t *Table) FindChain(name string) *Chain {
	if t == nil {
		return nil
	}
	for _, c := range t.Chains {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (t *Table) FindSet(name string) *Set {
	if t == nil {
		return nil
	}
	for _, s := range t.Sets {
		if s.Name == name {
			return s
		}
	}
	return nil
}

// Chain represents a base chain or regular sub-chain.
type Chain struct {
	Family   Family      `json:"family"`
	Table    string      `json:"table"`
	Name     string      `json:"name"`
	Handle   int         `json:"handle,omitempty"`
	Type     ChainType   `json:"type,omitempty"`
	Hook     ChainHook   `json:"hook,omitempty"`
	Priority int         `json:"priority"`
	Device   string      `json:"device,omitempty"` // Used by netdev ingress/egress
	Policy   ChainPolicy `json:"policy,omitempty"`
	Comment  string      `json:"comment,omitempty"`
	Rules    []*Rule     `json:"rules"`
}

func (c *Chain) IsBaseChain() bool {
	return c != nil && c.Type != "" && c.Hook != ""
}

// Set represents a named nftables set (e.g., IP blocklist, whitelist, port group, dynamic meter set).
type Set struct {
	Family    Family       `json:"family"`
	Table     string       `json:"table"`
	Name      string       `json:"name"`
	Handle    int          `json:"handle,omitempty"`
	KeyType   string       `json:"key_type"`            // ipv4_addr, ipv6_addr, inet_service, etc.
	Flags     []string     `json:"flags,omitempty"`     // interval, timeout, dynamic, constant
	Timeout   string       `json:"timeout,omitempty"`   // e.g. "1h", "3600s"
	MaxSize   int          `json:"max_size,omitempty"`  // size 65535
	IsDynamic bool         `json:"is_dynamic,omitempty"`
	Comment   string       `json:"comment,omitempty"`
	Elements  []SetElement `json:"elements,omitempty"`
}

func (s *Set) HasFlag(flag string) bool {
	for _, f := range s.Flags {
		if strings.EqualFold(f, flag) {
			return true
		}
	}
	return false
}

// SetElement represents one element in a named set.
type SetElement struct {
	Value   string `json:"value"`             // e.g. "1.2.3.4", "10.0.0.0/8", "8000-8010"
	Timeout string `json:"timeout,omitempty"` // e.g. "30m"
	Expires string `json:"expires,omitempty"` // remaining expiry from kernel, e.g. "24m12s"
	Comment string `json:"comment,omitempty"`
}

// PacketCounter stores packet and byte statistics for a rule.
type PacketCounter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// Rule represents an nftables rule in both structured (editable via Visual Builder)
// and raw expression fallback form (for exotic kernel expressions).
type Rule struct {
	Family Family `json:"family"`
	Table  string `json:"table"`
	Chain  string `json:"chain"`
	Handle int    `json:"handle,omitempty"`

	// Interface filters
	InIfaces  string `json:"in_ifaces,omitempty"`  // e.g. "eth0", "!= lo", "{ eth0, eth1 }"
	OutIfaces string `json:"out_ifaces,omitempty"` // e.g. "eth0", "wg0"

	// L3 Address filters (supports single IP, CIDR, range, @set, or "! 10.0.0.0/8")
	SrcAddr   string `json:"src_addr,omitempty"`
	DstAddr   string `json:"dst_addr,omitempty"`
	AddrProto string `json:"addr_proto,omitempty"` // optional hint: "ip" or "ip6"

	// L4 Protocol & Ports
	Protocol string `json:"protocol,omitempty"` // "", "tcp", "udp", "tcp+udp", "icmp", "icmpv6", "icmp+icmpv6"
	SrcPorts string `json:"src_ports,omitempty"`
	DstPorts string `json:"dst_ports,omitempty"`
	ICMPType string `json:"icmp_type,omitempty"` // e.g. "echo-request"

	// Connection tracking state
	CTStates []string `json:"ct_states,omitempty"` // e.g. ["established", "related"], ["new"], ["invalid"]

	// Rate limiting / Dynamic meter
	RateLimit      string `json:"rate_limit,omitempty"`       // e.g. "10/second", "5/minute burst 10 packets"
	RateLimitOver  bool   `json:"rate_limit_over,omitempty"`  // true => `limit rate over ...`
	PerIPMeterName string `json:"per_ip_meter_name,omitempty"` // if set, uses dynamic per-IP rate meter

	// Observability
	HasCounter bool           `json:"has_counter,omitempty"`
	Counter    *PacketCounter `json:"counter,omitempty"`
	LogEnabled bool           `json:"log_enabled,omitempty"`
	LogPrefix  string         `json:"log_prefix,omitempty"`

	// Action / Verdict
	Verdict      Verdict `json:"verdict"`
	RejectWith   string  `json:"reject_with,omitempty"`   // e.g. "icmpx type port-unreachable", "tcp reset"
	JumpTarget   string  `json:"jump_target,omitempty"`   // target chain for jump/goto
	NATTarget    string  `json:"nat_target,omitempty"`    // e.g. "192.168.1.20:80" or ":8080"
	Comment      string  `json:"comment,omitempty"`

	// RawExpr holds pre-rendered nft rule body if imported from raw/exotic expressions
	// that carry extra clauses beyond structured fields. When non-empty and IsRawOnly is true,
	// RenderExpr uses RawExpr directly while still supporting handle delete/move/view.
	RawExpr   string `json:"raw_expr,omitempty"`
	IsRawOnly bool   `json:"is_raw_only,omitempty"`
}

// OpKind categorizes a staged transaction step.
type OpKind string

const (
	OpAddTable     OpKind = "add_table"
	OpDeleteTable  OpKind = "delete_table"
	OpFlushTable   OpKind = "flush_table"
	OpAddChain     OpKind = "add_chain"
	OpEditChain    OpKind = "edit_chain"
	OpDeleteChain  OpKind = "delete_chain"
	OpFlushChain   OpKind = "flush_chain"
	OpAddSet       OpKind = "add_set"
	OpDeleteSet    OpKind = "delete_set"
	OpAddElement   OpKind = "add_element"
	OpDelElement   OpKind = "delete_element"
	OpAddRule      OpKind = "add_rule"
	OpInsertRule   OpKind = "insert_rule"
	OpReplaceRule  OpKind = "replace_rule"
	OpDeleteRule   OpKind = "delete_rule"
	OpBatchScript  OpKind = "batch_script"
)

// StagedOp represents a pending atomic nftables operation queued in the TUI.
type StagedOp struct {
	ID          int      `json:"id"`
	Kind        OpKind   `json:"kind"`
	SummaryCN   string   `json:"summary_cn"`
	SummaryEN   string   `json:"summary_en"`
	Commands    []string `json:"commands"` // Raw nft command lines (without leading `nft `, ready for `nft -f -`)
	RiskWarning string   `json:"risk_warning,omitempty"`
}

func (op StagedOp) Summary(lang string) string {
	if lang == "en" && op.SummaryEN != "" {
		return op.SummaryEN
	}
	if op.SummaryCN != "" {
		return op.SummaryCN
	}
	return op.SummaryEN
}

// FormatBytes formats packet byte counts nicely (B, KB, MB, GB).
func FormatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// FormatPackets formats packet counts compactly.
func FormatPackets(p uint64) string {
	if p < 1000 {
		return fmt.Sprintf("%d", p)
	}
	if p < 1_000_000 {
		return fmt.Sprintf("%.1fk", float64(p)/1000)
	}
	return fmt.Sprintf("%.1fM", float64(p)/1_000_000)
}
