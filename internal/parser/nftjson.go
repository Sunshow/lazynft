package parser

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/sunshow/lazynft/internal/model"
)

type nftJSONRoot struct {
	Nftables []map[string]json.RawMessage `json:"nftables"`
}

type jsonMetainfo struct {
	Version string `json:"version"`
}

type jsonTable struct {
	Family  string   `json:"family"`
	Name    string   `json:"name"`
	Handle  int      `json:"handle"`
	Flags   []string `json:"flags"`
	Comment string   `json:"comment"`
}

type jsonChain struct {
	Family  string `json:"family"`
	Table   string `json:"table"`
	Name    string `json:"name"`
	Handle  int    `json:"handle"`
	Type    string `json:"type"`
	Hook    string `json:"hook"`
	Prio    int    `json:"prio"`
	Dev     string `json:"dev"`
	Policy  string `json:"policy"`
	Comment string `json:"comment"`
}

type jsonSet struct {
	Family  string          `json:"family"`
	Table   string          `json:"table"`
	Name    string          `json:"name"`
	Handle  int             `json:"handle"`
	Type    json.RawMessage `json:"type"`
	Flags   []string        `json:"flags"`
	Timeout int             `json:"timeout"`
	Size    int             `json:"size"`
	Comment string          `json:"comment"`
	Elem    json.RawMessage `json:"elem"`
}

type jsonRule struct {
	Family  string                       `json:"family"`
	Table   string                       `json:"table"`
	Chain   string                       `json:"chain"`
	Handle  int                          `json:"handle"`
	Comment string                       `json:"comment"`
	Expr    []map[string]json.RawMessage `json:"expr"`
}

// ParseJSON parses `nft -j -a list ruleset` output into a structured model.Ruleset.
func ParseJSON(data []byte) (*model.Ruleset, error) {
	var root nftJSONRoot
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("解析 nft JSON 失败: %w", err)
	}

	rs := &model.Ruleset{
		Tables: []*model.Table{},
	}

	ensureTable := func(fam, name string) *model.Table {
		t := rs.FindTable(model.Family(fam), name)
		if t == nil {
			t = &model.Table{
				Family: model.Family(fam),
				Name:   name,
				Chains: []*model.Chain{},
				Sets:   []*model.Set{},
			}
			rs.Tables = append(rs.Tables, t)
		}
		return t
	}

	for _, item := range root.Nftables {
		if raw, ok := item["metainfo"]; ok {
			var mi jsonMetainfo
			if json.Unmarshal(raw, &mi) == nil {
				rs.Version = mi.Version
			}
			continue
		}

		if raw, ok := item["table"]; ok {
			var jt jsonTable
			if err := json.Unmarshal(raw, &jt); err != nil {
				continue
			}
			t := ensureTable(jt.Family, jt.Name)
			t.Handle = jt.Handle
			t.Flags = jt.Flags
			t.Comment = jt.Comment
			continue
		}

		if raw, ok := item["chain"]; ok {
			var jc jsonChain
			if err := json.Unmarshal(raw, &jc); err != nil {
				continue
			}
			t := ensureTable(jc.Family, jc.Table)
			c := t.FindChain(jc.Name)
			if c == nil {
				c = &model.Chain{
					Family: model.Family(jc.Family),
					Table:  jc.Table,
					Name:   jc.Name,
					Rules:  []*model.Rule{},
				}
				t.Chains = append(t.Chains, c)
			}
			c.Handle = jc.Handle
			c.Type = model.ChainType(jc.Type)
			c.Hook = model.ChainHook(jc.Hook)
			c.Priority = jc.Prio
			c.Device = jc.Dev
			c.Policy = model.ChainPolicy(jc.Policy)
			c.Comment = jc.Comment
			continue
		}

		if raw, ok := item["set"]; ok {
			var js jsonSet
			if err := json.Unmarshal(raw, &js); err != nil {
				continue
			}
			// Skip anonymous internal kernel sets like __set0
			if strings.HasPrefix(js.Name, "__") {
				continue
			}
			t := ensureTable(js.Family, js.Table)
			s := &model.Set{
				Family:   model.Family(js.Family),
				Table:    js.Table,
				Name:     js.Name,
				Handle:   js.Handle,
				KeyType:  decodeSetType(js.Type),
				Flags:    js.Flags,
				MaxSize:  js.Size,
				Comment:  js.Comment,
				Elements: decodeSetElems(js.Elem),
			}
			if js.Timeout > 0 {
				s.Timeout = formatSecondsDuration(js.Timeout)
			}
			for _, f := range js.Flags {
				if f == "dynamic" {
					s.IsDynamic = true
				}
			}
			t.Sets = append(t.Sets, s)
			continue
		}

		if raw, ok := item["rule"]; ok {
			var jr jsonRule
			if err := json.Unmarshal(raw, &jr); err != nil {
				continue
			}
			t := ensureTable(jr.Family, jr.Table)
			c := t.FindChain(jr.Chain)
			if c == nil {
				c = &model.Chain{
					Family: model.Family(jr.Family),
					Table:  jr.Table,
					Name:   jr.Chain,
					Rules:  []*model.Rule{},
				}
				t.Chains = append(t.Chains, c)
			}
			rule := decodeJSONRule(&jr)
			c.Rules = append(c.Rules, rule)
		}
	}

	return rs, nil
}

func decodeSetType(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "ipv4_addr"
	}
	var single string
	if json.Unmarshal(raw, &single) == nil && single != "" {
		return single
	}
	var multi []string
	if json.Unmarshal(raw, &multi) == nil && len(multi) > 0 {
		return strings.Join(multi, " . ")
	}
	return "ipv4_addr"
}

func decodeSetElems(raw json.RawMessage) []model.SetElement {
	if len(raw) == 0 {
		return nil
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) != nil {
		return nil
	}
	out := make([]model.SetElement, 0, len(arr))
	for _, item := range arr {
		var wrapper map[string]json.RawMessage
		if json.Unmarshal(item, &wrapper) == nil {
			if elemRaw, ok := wrapper["elem"]; ok {
				var detail struct {
					Val     json.RawMessage `json:"val"`
					Timeout int             `json:"timeout"`
					Expires int             `json:"expires"`
					Comment string          `json:"comment"`
				}
				if json.Unmarshal(elemRaw, &detail) == nil {
					se := model.SetElement{
						Value:   decodeValueExpr(detail.Val),
						Comment: detail.Comment,
					}
					if detail.Timeout > 0 {
						se.Timeout = formatSecondsDuration(detail.Timeout)
					}
					if detail.Expires > 0 {
						se.Expires = formatSecondsDuration(detail.Expires)
					}
					if se.Value != "" {
						out = append(out, se)
					}
					continue
				}
			}
		}
		v := decodeValueExpr(item)
		if v != "" {
			out = append(out, model.SetElement{Value: v})
		}
	}
	return out
}

func decodeJSONRule(jr *jsonRule) *model.Rule {
	r := &model.Rule{
		Family:  model.Family(jr.Family),
		Table:   jr.Table,
		Chain:   jr.Chain,
		Handle:  jr.Handle,
		Comment: jr.Comment,
	}

	var rawParts []string
	hasUnknown := false
	hasL4TCP := false
	hasL4UDP := false

	for _, stmt := range jr.Expr {
		for key, payload := range stmt {
			switch key {
			case "match":
				ok, part := applyMatchStmt(r, payload, &hasL4TCP, &hasL4UDP)
				if part != "" {
					rawParts = append(rawParts, part)
				}
				if !ok {
					hasUnknown = true
				}

			case "counter":
				r.HasCounter = true
				var cnt struct {
					Packets uint64 `json:"packets"`
					Bytes   uint64 `json:"bytes"`
				}
				if json.Unmarshal(payload, &cnt) == nil {
					r.Counter = &model.PacketCounter{Packets: cnt.Packets, Bytes: cnt.Bytes}
				}
				rawParts = append(rawParts, "counter")

			case "log":
				r.LogEnabled = true
				var lg struct {
					Prefix string `json:"prefix"`
				}
				if json.Unmarshal(payload, &lg) == nil && lg.Prefix != "" {
					r.LogPrefix = lg.Prefix
					rawParts = append(rawParts, fmt.Sprintf("log prefix %q", lg.Prefix))
				} else {
					rawParts = append(rawParts, "log")
				}

			case "limit":
				var lim struct {
					Rate  int    `json:"rate"`
					Per   string `json:"per"`
					Burst int    `json:"burst"`
					Unit  string `json:"unit"`
					Inv   bool   `json:"inv"`
				}
				if json.Unmarshal(payload, &lim) == nil && lim.Rate > 0 {
					rl := fmt.Sprintf("%d/%s", lim.Rate, lim.Per)
					if lim.Burst > 0 {
						unit := lim.Unit
						if unit == "" {
							unit = "packets"
						}
						rl += fmt.Sprintf(" burst %d %s", lim.Burst, unit)
					}
					r.RateLimit = rl
					r.RateLimitOver = lim.Inv
					rawParts = append(rawParts, model.NormalizeRateLimit(rl, lim.Inv))
				} else {
					hasUnknown = true
				}

			case "accept":
				r.Verdict = model.VerdictAccept
				rawParts = append(rawParts, "accept")

			case "drop":
				r.Verdict = model.VerdictDrop
				rawParts = append(rawParts, "drop")

			case "return":
				r.Verdict = model.VerdictReturn
				rawParts = append(rawParts, "return")

			case "reject":
				r.Verdict = model.VerdictReject
				var rej struct {
					Type string `json:"type"`
					Expr string `json:"expr"`
				}
				if json.Unmarshal(payload, &rej) == nil && rej.Type != "" && rej.Expr != "" {
					if rej.Type == "tcp reset" {
						r.RejectWith = "tcp reset"
					} else {
						r.RejectWith = fmt.Sprintf("%s type %s", rej.Type, rej.Expr)
					}
					rawParts = append(rawParts, "reject with "+r.RejectWith)
				} else {
					rawParts = append(rawParts, "reject")
				}

			case "jump", "goto":
				var j struct {
					Target string `json:"target"`
				}
				_ = json.Unmarshal(payload, &j)
				if key == "jump" {
					r.Verdict = model.VerdictJump
				} else {
					r.Verdict = model.VerdictGoto
				}
				r.JumpTarget = j.Target
				rawParts = append(rawParts, key+" "+j.Target)

			case "masquerade":
				r.Verdict = model.VerdictMasquerade
				rawParts = append(rawParts, "masquerade")

			case "dnat", "snat":
				var nat struct {
					Addr   json.RawMessage `json:"addr"`
					Port   json.RawMessage `json:"port"`
					Family string          `json:"family"`
				}
				_ = json.Unmarshal(payload, &nat)
				addr := decodeValueExpr(nat.Addr)
				port := decodeValueExpr(nat.Port)
				target := addr
				if port != "" {
					if strings.Contains(addr, ":") && !strings.HasPrefix(addr, "[") {
						target = fmt.Sprintf("[%s]:%s", addr, port)
					} else {
						target = addr + ":" + port
					}
				}
				if key == "dnat" {
					r.Verdict = model.VerdictDNAT
				} else {
					r.Verdict = model.VerdictSNAT
				}
				r.NATTarget = target
				if nat.Family != "" && r.Family == model.FamilyInet {
					rawParts = append(rawParts, fmt.Sprintf("%s %s to %s", key, nat.Family, target))
				} else {
					rawParts = append(rawParts, fmt.Sprintf("%s to %s", key, target))
				}

			case "redirect":
				r.Verdict = model.VerdictRedirect
				var red struct {
					Port json.RawMessage `json:"port"`
				}
				_ = json.Unmarshal(payload, &red)
				port := decodeValueExpr(red.Port)
				if port != "" {
					r.NATTarget = ":" + port
					rawParts = append(rawParts, "redirect to :"+port)
				} else {
					rawParts = append(rawParts, "redirect")
				}

			case "add", "meter":
				// Dynamic set meter e.g. `add @ssh_meter { ip saddr limit rate 6/minute }`
				var dyn struct {
					Op   string          `json:"op"`
					Set  string          `json:"set"`
					Name string          `json:"name"`
					Elem json.RawMessage `json:"elem"`
					Stmt json.RawMessage `json:"stmt"`
				}
				if json.Unmarshal(payload, &dyn) == nil {
					setName := strings.TrimPrefix(dyn.Set, "@")
					if setName == "" {
						setName = dyn.Name
					}
					rl := extractNestedLimit(dyn.Stmt)
					if setName != "" && rl != "" {
						r.PerIPMeterName = setName
						r.RateLimit = rl
						rawParts = append(rawParts, fmt.Sprintf("add @%s { ip saddr limit rate %s }", setName, rl))
						continue
					}
				}
				hasUnknown = true
				rawParts = append(rawParts, fmt.Sprintf("%s %s", key, string(payload)))

			default:
				hasUnknown = true
				rawParts = append(rawParts, key)
			}
		}
	}

	if hasL4TCP && hasL4UDP {
		r.Protocol = "tcp+udp"
	}
	if jr.Comment != "" {
		rawParts = append(rawParts, fmt.Sprintf("comment %q", jr.Comment))
	}
	r.RawExpr = strings.Join(rawParts, " ")
	if hasUnknown {
		r.IsRawOnly = true
	}
	return r
}

func extractNestedLimit(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	decodeOne := func(obj map[string]json.RawMessage) string {
		if limRaw, ok := obj["limit"]; ok {
			var lim struct {
				Rate  int    `json:"rate"`
				Per   string `json:"per"`
				Burst int    `json:"burst"`
				Unit  string `json:"unit"`
			}
			if json.Unmarshal(limRaw, &lim) == nil && lim.Rate > 0 {
				rl := fmt.Sprintf("%d/%s", lim.Rate, lim.Per)
				if lim.Burst > 0 {
					u := lim.Unit
					if u == "" {
						u = "packets"
					}
					rl += fmt.Sprintf(" burst %d %s", lim.Burst, u)
				}
				return rl
			}
		}
		return ""
	}
	var single map[string]json.RawMessage
	if json.Unmarshal(raw, &single) == nil {
		if s := decodeOne(single); s != "" {
			return s
		}
	}
	var list []map[string]json.RawMessage
	if json.Unmarshal(raw, &list) == nil {
		for _, item := range list {
			if s := decodeOne(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func applyMatchStmt(r *model.Rule, raw json.RawMessage, hasTCP, hasUDP *bool) (bool, string) {
	var m struct {
		Op    string                     `json:"op"`
		Left  map[string]json.RawMessage `json:"left"`
		Right json.RawMessage            `json:"right"`
	}
	if json.Unmarshal(raw, &m) != nil {
		return false, ""
	}
	negPrefix := ""
	opStr := ""
	if m.Op == "!=" {
		negPrefix = "!= "
		opStr = " != "
	} else if m.Op != "" && m.Op != "==" && m.Op != "in" {
		// Bitmask or relational operator
		return false, ""
	} else {
		opStr = " "
	}

	rightVal := decodeValueExpr(m.Right)
	if rightVal == "" {
		return false, ""
	}

	// 1. Payload match (`ip saddr`, `tcp dport`, `icmp type`, `th dport`, etc.)
	if pRaw, ok := m.Left["payload"]; ok {
		var pl struct {
			Protocol string `json:"protocol"`
			Field    string `json:"field"`
		}
		if json.Unmarshal(pRaw, &pl) != nil {
			return false, ""
		}
		rawClause := fmt.Sprintf("%s %s%s%s", pl.Protocol, pl.Field, opStr, rightVal)
		switch pl.Protocol {
		case "ip", "ip6":
			r.AddrProto = pl.Protocol
			switch pl.Field {
			case "saddr":
				r.SrcAddr = negPrefix + strings.Trim(rightVal, "{} ")
				return true, rawClause
			case "daddr":
				r.DstAddr = negPrefix + strings.Trim(rightVal, "{} ")
				return true, rawClause
			case "protocol", "nexthdr":
				r.Protocol = strings.Trim(rightVal, "\" ")
				return true, rawClause
			}
		case "tcp", "udp":
			if pl.Protocol == "tcp" {
				*hasTCP = true
			} else {
				*hasUDP = true
			}
			r.Protocol = pl.Protocol
			switch pl.Field {
			case "dport":
				r.DstPorts = negPrefix + strings.Trim(rightVal, "{} ")
				return true, rawClause
			case "sport":
				r.SrcPorts = negPrefix + strings.Trim(rightVal, "{} ")
				return true, rawClause
			}
		case "th":
			switch pl.Field {
			case "dport":
				r.DstPorts = negPrefix + strings.Trim(rightVal, "{} ")
				return true, rawClause
			case "sport":
				r.SrcPorts = negPrefix + strings.Trim(rightVal, "{} ")
				return true, rawClause
			}
		case "icmp", "icmpv6":
			r.Protocol = pl.Protocol
			if pl.Field == "type" {
				r.ICMPType = strings.Trim(rightVal, "{} ")
				return true, rawClause
			}
		}
		return false, rawClause
	}

	// 2. Meta match (`iifname`, `oifname`, `l4proto`)
	if metaRaw, ok := m.Left["meta"]; ok {
		var mt struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(metaRaw, &mt) != nil {
			return false, ""
		}
		rawClause := fmt.Sprintf("meta %s%s%s", mt.Key, opStr, rightVal)
		cleanVal := strings.Trim(rightVal, "\"{} ")
		cleanVal = strings.ReplaceAll(cleanVal, "\"", "")
		switch mt.Key {
		case "iifname", "iif":
			r.InIfaces = negPrefix + cleanVal
			return true, fmt.Sprintf("%s%s%s", mt.Key, opStr, rightVal)
		case "oifname", "oif":
			r.OutIfaces = negPrefix + cleanVal
			return true, fmt.Sprintf("%s%s%s", mt.Key, opStr, rightVal)
		case "l4proto":
			if strings.Contains(cleanVal, "tcp") && strings.Contains(cleanVal, "udp") {
				*hasTCP = true
				*hasUDP = true
				r.Protocol = "tcp+udp"
			} else if strings.Contains(cleanVal, "icmp") && strings.Contains(cleanVal, "ipv6-icmp") {
				r.Protocol = "icmp+icmpv6"
			} else {
				r.Protocol = strings.TrimSpace(cleanVal)
			}
			return true, rawClause
		}
		return false, rawClause
	}

	// 3. Conntrack match (`ct state`)
	if ctRaw, ok := m.Left["ct"]; ok {
		var ct struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(ctRaw, &ct) == nil && ct.Key == "state" && m.Op != "!=" {
			clean := strings.Trim(rightVal, "{} ")
			parts := strings.Split(clean, ",")
			states := make([]string, 0, len(parts))
			for _, p := range parts {
				p = strings.Trim(strings.TrimSpace(p), "\"")
				if p != "" {
					states = append(states, p)
				}
			}
			r.CTStates = states
			return true, fmt.Sprintf("ct state%s%s", opStr, rightVal)
		}
	}

	return false, ""
}

func decodeValueExpr(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var num int64
	if json.Unmarshal(raw, &num) == nil {
		return strconv.FormatInt(num, 10)
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) == nil {
		items := make([]string, 0, len(arr))
		for _, el := range arr {
			v := decodeValueExpr(el)
			if v != "" {
				items = append(items, v)
			}
		}
		if len(items) == 1 {
			return items[0]
		}
		return "{ " + strings.Join(items, ", ") + " }"
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) == nil {
		if prefRaw, ok := obj["prefix"]; ok {
			var pref struct {
				Addr string `json:"addr"`
				Len  int    `json:"len"`
			}
			if json.Unmarshal(prefRaw, &pref) == nil {
				return fmt.Sprintf("%s/%d", pref.Addr, pref.Len)
			}
		}
		if rngRaw, ok := obj["range"]; ok {
			var rng [2]json.RawMessage
			if json.Unmarshal(rngRaw, &rng) == nil {
				return fmt.Sprintf("%s-%s", decodeValueExpr(rng[0]), decodeValueExpr(rng[1]))
			}
		}
		if setRaw, ok := obj["set"]; ok {
			var setArr []json.RawMessage
			if json.Unmarshal(setRaw, &setArr) == nil {
				items := make([]string, 0, len(setArr))
				for _, el := range setArr {
					if v := decodeValueExpr(el); v != "" {
						items = append(items, v)
					}
				}
				return "{ " + strings.Join(items, ", ") + " }"
			}
		}
	}
	return ""
}

func formatSecondsDuration(sec int) string {
	if sec <= 0 {
		return ""
	}
	if sec%86400 == 0 {
		return fmt.Sprintf("%dd", sec/86400)
	}
	if sec%3600 == 0 {
		return fmt.Sprintf("%dh", sec/3600)
	}
	if sec%60 == 0 {
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}
