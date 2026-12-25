package parser

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/sunshow/lazynft/internal/model"
)

var (
	handleCommentRe = regexp.MustCompile(`#\s*handle\s+(\d+)\s*$`)
	quotedCommentRe = regexp.MustCompile(`\bcomment\s+"([^"]*)"`)
	logPrefixRe     = regexp.MustCompile(`\blog\s+prefix\s+"([^"]*)"`)
	counterStatsRe  = regexp.MustCompile(`\bcounter\s+packets\s+(\d+)\s+bytes\s+(\d+)`)
	prioMap         = map[string]int{
		"raw":      -300,
		"mangle":   -150,
		"dstnat":   -100,
		"filter":   0,
		"security": 50,
		"srcnat":   100,
	}
)

// ParseText parses either a declarative `.nft` ruleset (`table inet filter { ... }`, including `nft -a list ruleset`)
// OR a sequence of nft command lines (`add table ...`, `add rule ...`) into a model.Ruleset.
func ParseText(content string) (*model.Ruleset, error) {
	trimmed := strings.TrimSpace(content)
	if strings.HasPrefix(trimmed, "{") {
		return ParseJSON([]byte(trimmed))
	}

	rs := &model.Ruleset{
		Tables: []*model.Table{},
	}
	nextHandle := 100

	var curTable *model.Table
	var curChain *model.Chain
	var curSet *model.Set
	inSetElemBlock := false
	var elemBuf strings.Builder

	lines := strings.Split(content, "\n")
	for _, rawLine := range lines {
		line, handle := extractTrailingHandle(rawLine)
		line = stripInlineComment(line)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Handle multi-line `elements = { ... }` inside set block
		if inSetElemBlock && curSet != nil {
			elemBuf.WriteString(" " + line)
			if strings.Contains(line, "}") {
				inSetElemBlock = false
				curSet.Elements = append(curSet.Elements, parseSetElementsString(elemBuf.String())...)
				elemBuf.Reset()
			}
			continue
		}

		if line == "flush ruleset" {
			rs.Tables = []*model.Table{}
			curTable, curChain, curSet = nil, nil, nil
			continue
		}

		// Top-level command lines (`add table ...`, `add chain ...`, `add rule ...`, `delete ...`, etc.)
		if curTable == nil && isCommandLine(line) {
			if err := ApplyCommandToRuleset(rs, line, &nextHandle); err != nil {
				return nil, err
			}
			continue
		}

		// Closing braces
		if line == "}" {
			if curChain != nil {
				curChain = nil
			} else if curSet != nil {
				curSet = nil
			} else if curTable != nil {
				curTable = nil
			}
			continue
		}

		// `table <family> <name> {`
		if curTable == nil && strings.HasPrefix(line, "table ") {
			hdr := strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(line, "{")), ";")
			fields := strings.Fields(hdr)
			if len(fields) >= 3 {
				fam := model.Family(fields[1])
				name := fields[2]
				curTable = rs.FindTable(fam, name)
				if curTable == nil {
					if handle == 0 {
						nextHandle++
						handle = nextHandle
					}
					curTable = &model.Table{
						Family: fam,
						Name:   name,
						Handle: handle,
						Chains: []*model.Chain{},
						Sets:   []*model.Set{},
					}
					rs.Tables = append(rs.Tables, curTable)
				}
			}
			continue
		}

		if curTable == nil {
			continue
		}

		// Inside Table: `chain <name> {`
		if curChain == nil && curSet == nil && strings.HasPrefix(line, "chain ") {
			// Could also be single-line `chain foo { type filter hook input priority 0; }`
			openIdx := strings.Index(line, "{")
			closeIdx := strings.LastIndex(line, "}")
			hdr := line
			if openIdx >= 0 {
				hdr = line[:openIdx]
			}
			fields := strings.Fields(hdr)
			if len(fields) >= 2 {
				if handle == 0 {
					nextHandle++
					handle = nextHandle
				}
				c := &model.Chain{
					Family: curTable.Family,
					Table:  curTable.Name,
					Name:   fields[1],
					Handle: handle,
					Rules:  []*model.Rule{},
				}
				curTable.Chains = append(curTable.Chains, c)
				if openIdx >= 0 && closeIdx > openIdx {
					inner := line[openIdx+1 : closeIdx]
					parseChainHeaderSpec(c, inner)
				} else {
					curChain = c
				}
			}
			continue
		}

		// Inside Table: `set <name> {`
		if curChain == nil && curSet == nil && strings.HasPrefix(line, "set ") {
			openIdx := strings.Index(line, "{")
			closeIdx := strings.LastIndex(line, "}")
			hdr := line
			if openIdx >= 0 {
				hdr = line[:openIdx]
			}
			fields := strings.Fields(hdr)
			if len(fields) >= 2 {
				if handle == 0 {
					nextHandle++
					handle = nextHandle
				}
				s := &model.Set{
					Family:  curTable.Family,
					Table:   curTable.Name,
					Name:    fields[1],
					Handle:  handle,
					KeyType: "ipv4_addr",
				}
				curTable.Sets = append(curTable.Sets, s)
				if openIdx >= 0 && closeIdx > openIdx {
					parseSetBodyLine(s, line[openIdx+1:closeIdx])
				} else {
					curSet = s
				}
			}
			continue
		}

		// Inside Set block
		if curSet != nil {
			if strings.HasPrefix(line, "elements") && !strings.Contains(line, "}") {
				inSetElemBlock = true
				elemBuf.Reset()
				elemBuf.WriteString(line)
				continue
			}
			parseSetBodyLine(curSet, line)
			continue
		}

		// Inside Chain block
		if curChain != nil {
			if strings.HasPrefix(line, "type ") && strings.Contains(line, "hook ") {
				parseChainHeaderSpec(curChain, line)
				continue
			}
			if handle == 0 {
				nextHandle++
				handle = nextHandle
			}
			r := ParseRuleExprLine(curTable.Family, curTable.Name, curChain.Name, handle, line)
			curChain.Rules = append(curChain.Rules, r)
		}
	}

	return rs, nil
}

func isCommandLine(line string) bool {
	for _, p := range []string{"add ", "insert ", "replace ", "delete ", "flush ", "create "} {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

// ApplyCommandToRuleset applies one raw `nft` command line to an in-memory model.Ruleset (used by both text parser and SandboxBackend).
func ApplyCommandToRuleset(rs *model.Ruleset, rawCmd string, nextHandle *int) error {
	cmd := strings.TrimSpace(rawCmd)
	if cmd == "" || strings.HasPrefix(cmd, "#") {
		return nil
	}
	if cmd == "flush ruleset" {
		rs.Tables = []*model.Table{}
		return nil
	}

	allocHandle := func() int {
		*nextHandle++
		return *nextHandle
	}

	fields := strings.Fields(cmd)
	if len(fields) < 2 {
		return fmt.Errorf("不完整的 nft 命令: %s", cmd)
	}
	verb := fields[0]
	obj := fields[1]

	ensureTable := func(fam model.Family, name string) *model.Table {
		t := rs.FindTable(fam, name)
		if t == nil {
			t = &model.Table{
				Family: fam,
				Name:   name,
				Handle: allocHandle(),
				Chains: []*model.Chain{},
				Sets:   []*model.Set{},
			}
			rs.Tables = append(rs.Tables, t)
		}
		return t
	}

	switch obj {
	case "table":
		if len(fields) < 4 {
			return fmt.Errorf("table 命令缺少参数: %s", cmd)
		}
		fam := model.Family(fields[2])
		name := fields[3]
		switch verb {
		case "add", "create":
			ensureTable(fam, name)
		case "flush":
			if t := rs.FindTable(fam, name); t != nil {
				for _, c := range t.Chains {
					c.Rules = []*model.Rule{}
				}
			}
		case "delete":
			filtered := make([]*model.Table, 0, len(rs.Tables))
			for _, t := range rs.Tables {
				if !(t.Family == fam && t.Name == name) {
					filtered = append(filtered, t)
				}
			}
			rs.Tables = filtered
		}
		return nil

	case "chain":
		if len(fields) < 5 {
			return fmt.Errorf("chain 命令缺少参数: %s", cmd)
		}
		fam := model.Family(fields[2])
		tblName := fields[3]
		chainName := strings.TrimSuffix(fields[4], "{")
		switch verb {
		case "add", "create":
			t := ensureTable(fam, tblName)
			c := t.FindChain(chainName)
			if c == nil {
				c = &model.Chain{
					Family: fam,
					Table:  tblName,
					Name:   chainName,
					Handle: allocHandle(),
					Rules:  []*model.Rule{},
				}
				t.Chains = append(t.Chains, c)
			}
			if idx := strings.Index(cmd, "{"); idx >= 0 {
				closeIdx := strings.LastIndex(cmd, "}")
				if closeIdx > idx {
					parseChainHeaderSpec(c, cmd[idx+1:closeIdx])
				}
			}
		case "flush":
			if t := rs.FindTable(fam, tblName); t != nil {
				if c := t.FindChain(chainName); c != nil {
					c.Rules = []*model.Rule{}
				}
			}
		case "delete":
			if t := rs.FindTable(fam, tblName); t != nil {
				filtered := make([]*model.Chain, 0, len(t.Chains))
				for _, c := range t.Chains {
					if c.Name != chainName {
						filtered = append(filtered, c)
					}
				}
				t.Chains = filtered
			}
		}
		return nil

	case "set":
		if len(fields) < 5 {
			return fmt.Errorf("set 命令缺少参数: %s", cmd)
		}
		fam := model.Family(fields[2])
		tblName := fields[3]
		setName := strings.TrimSuffix(fields[4], "{")
		switch verb {
		case "add", "create":
			t := ensureTable(fam, tblName)
			s := t.FindSet(setName)
			if s == nil {
				s = &model.Set{
					Family:  fam,
					Table:   tblName,
					Name:    setName,
					Handle:  allocHandle(),
					KeyType: "ipv4_addr",
				}
				t.Sets = append(t.Sets, s)
			}
			if idx := strings.Index(cmd, "{"); idx >= 0 {
				closeIdx := strings.LastIndex(cmd, "}")
				if closeIdx > idx {
					for _, seg := range strings.Split(cmd[idx+1:closeIdx], ";") {
						parseSetBodyLine(s, seg)
					}
				}
			}
		case "flush":
			if t := rs.FindTable(fam, tblName); t != nil {
				if s := t.FindSet(setName); s != nil {
					s.Elements = nil
				}
			}
		case "delete":
			if t := rs.FindTable(fam, tblName); t != nil {
				filtered := make([]*model.Set, 0, len(t.Sets))
				for _, s := range t.Sets {
					if s.Name != setName {
						filtered = append(filtered, s)
					}
				}
				t.Sets = filtered
			}
		}
		return nil

	case "element":
		if len(fields) < 6 {
			return fmt.Errorf("element 命令缺少参数: %s", cmd)
		}
		fam := model.Family(fields[2])
		tblName := fields[3]
		setName := fields[4]
		t := rs.FindTable(fam, tblName)
		if t == nil {
			return fmt.Errorf("找不到表 %s %s", fam, tblName)
		}
		s := t.FindSet(setName)
		if s == nil {
			return fmt.Errorf("找不到集合 %s", setName)
		}
		elems := parseSetElementsString(cmd)
		if verb == "add" || verb == "create" {
			for _, ne := range elems {
				exists := false
				for i, cur := range s.Elements {
					if cur.Value == ne.Value {
						s.Elements[i] = ne
						exists = true
						break
					}
				}
				if !exists {
					s.Elements = append(s.Elements, ne)
				}
			}
		} else if verb == "delete" {
			rm := map[string]bool{}
			for _, ne := range elems {
				rm[ne.Value] = true
			}
			kept := make([]model.SetElement, 0, len(s.Elements))
			for _, cur := range s.Elements {
				if !rm[cur.Value] {
					kept = append(kept, cur)
				}
			}
			s.Elements = kept
		}
		return nil

	case "rule":
		if len(fields) < 6 {
			return fmt.Errorf("rule 命令缺少参数: %s", cmd)
		}
		fam := model.Family(fields[2])
		tblName := fields[3]
		chainName := fields[4]

		if verb == "delete" {
			// `delete rule <fam> <tbl> <chain> handle <id>`
			for i := 5; i < len(fields)-1; i++ {
				if fields[i] == "handle" {
					h, _ := strconv.Atoi(fields[i+1])
					if t := rs.FindTable(fam, tblName); t != nil {
						if c := t.FindChain(chainName); c != nil {
							kept := make([]*model.Rule, 0, len(c.Rules))
							for _, r := range c.Rules {
								if r.Handle != h {
									kept = append(kept, r)
								}
							}
							c.Rules = kept
						}
					}
					return nil
				}
			}
			return nil
		}

		t := ensureTable(fam, tblName)
		c := t.FindChain(chainName)
		if c == nil {
			c = &model.Chain{
				Family: fam,
				Table:  tblName,
				Name:   chainName,
				Handle: allocHandle(),
				Rules:  []*model.Rule{},
			}
			t.Chains = append(t.Chains, c)
		}

		// Strip `<verb> rule <fam> <tbl> <chain>` prefix
		prefixRe := regexp.MustCompile(`^(?:add|insert|replace)\s+rule\s+\S+\s+\S+\s+\S+\s+`)
		rest := prefixRe.ReplaceAllString(cmd, "")
		posHandle := 0
		repHandle := 0
		if strings.HasPrefix(rest, "position ") {
			pFields := strings.Fields(rest)
			if len(pFields) >= 2 {
				posHandle, _ = strconv.Atoi(pFields[1])
				rest = strings.TrimSpace(strings.TrimPrefix(rest, "position "+pFields[1]))
			}
		} else if strings.HasPrefix(rest, "handle ") {
			hFields := strings.Fields(rest)
			if len(hFields) >= 2 {
				repHandle, _ = strconv.Atoi(hFields[1])
				rest = strings.TrimSpace(strings.TrimPrefix(rest, "handle "+hFields[1]))
			}
		}

		if verb == "replace" && repHandle > 0 {
			newRule := ParseRuleExprLine(fam, tblName, chainName, repHandle, rest)
			for i, r := range c.Rules {
				if r.Handle == repHandle {
					c.Rules[i] = newRule
					return nil
				}
			}
			c.Rules = append(c.Rules, newRule)
			return nil
		}

		newRule := ParseRuleExprLine(fam, tblName, chainName, allocHandle(), rest)
		if verb == "insert" {
			if posHandle > 0 {
				inserted := false
				out := make([]*model.Rule, 0, len(c.Rules)+1)
				for _, r := range c.Rules {
					if r.Handle == posHandle && !inserted {
						out = append(out, newRule)
						inserted = true
					}
					out = append(out, r)
				}
				if !inserted {
					out = append([]*model.Rule{newRule}, c.Rules...)
				}
				c.Rules = out
			} else {
				c.Rules = append([]*model.Rule{newRule}, c.Rules...)
			}
		} else {
			if posHandle > 0 {
				inserted := false
				out := make([]*model.Rule, 0, len(c.Rules)+1)
				for _, r := range c.Rules {
					out = append(out, r)
					if r.Handle == posHandle && !inserted {
						out = append(out, newRule)
						inserted = true
					}
				}
				if !inserted {
					out = append(out, newRule)
				}
				c.Rules = out
			} else {
				c.Rules = append(c.Rules, newRule)
			}
		}
		return nil
	}

	return nil
}

func extractTrailingHandle(line string) (string, int) {
	m := handleCommentRe.FindStringSubmatch(line)
	if len(m) == 2 {
		h, _ := strconv.Atoi(m[1])
		return handleCommentRe.ReplaceAllString(line, ""), h
	}
	return line, 0
}

func stripInlineComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		if line[i] == '"' {
			inQuote = !inQuote
		} else if line[i] == '#' && !inQuote {
			return line[:i]
		}
	}
	return line
}

func parseChainHeaderSpec(c *model.Chain, spec string) {
	for _, stmt := range strings.Split(spec, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		tokens := strings.Fields(stmt)
		for i := 0; i < len(tokens); i++ {
			switch tokens[i] {
			case "type":
				if i+1 < len(tokens) {
					c.Type = model.ChainType(tokens[i+1])
					i++
				}
			case "hook":
				if i+1 < len(tokens) {
					c.Hook = model.ChainHook(tokens[i+1])
					i++
				}
			case "device":
				if i+1 < len(tokens) {
					c.Device = strings.Trim(tokens[i+1], "\"")
					i++
				}
			case "priority":
				if i+1 < len(tokens) {
					val := tokens[i+1]
					if p, err := strconv.Atoi(val); err == nil {
						c.Priority = p
					} else if base, ok := prioMap[val]; ok {
						c.Priority = base
					}
					i++
				}
			case "policy":
				if i+1 < len(tokens) {
					c.Policy = model.ChainPolicy(tokens[i+1])
					i++
				}
			}
		}
	}
}

func parseSetBodyLine(s *model.Set, line string) {
	line = strings.TrimSpace(strings.TrimSuffix(line, ";"))
	if line == "" {
		return
	}
	if strings.HasPrefix(line, "type ") {
		s.KeyType = strings.TrimSpace(strings.TrimPrefix(line, "type "))
		return
	}
	if strings.HasPrefix(line, "flags ") {
		rawFlags := strings.Split(strings.TrimPrefix(line, "flags "), ",")
		s.Flags = nil
		for _, f := range rawFlags {
			f = strings.TrimSpace(f)
			if f != "" {
				s.Flags = append(s.Flags, f)
				if f == "dynamic" {
					s.IsDynamic = true
				}
			}
		}
		return
	}
	if strings.HasPrefix(line, "timeout ") {
		s.Timeout = strings.TrimSpace(strings.TrimPrefix(line, "timeout "))
		return
	}
	if strings.HasPrefix(line, "size ") {
		sz, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "size ")))
		s.MaxSize = sz
		return
	}
	if strings.Contains(line, "elements") {
		s.Elements = append(s.Elements, parseSetElementsString(line)...)
	}
}

func parseSetElementsString(s string) []model.SetElement {
	openIdx := strings.Index(s, "{")
	closeIdx := strings.LastIndex(s, "}")
	if openIdx < 0 || closeIdx <= openIdx {
		return nil
	}
	inner := s[openIdx+1 : closeIdx]
	parts := strings.Split(inner, ",")
	out := make([]model.SetElement, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		el := model.SetElement{}
		if m := quotedCommentRe.FindStringSubmatch(p); len(m) == 2 {
			el.Comment = m[1]
			p = strings.TrimSpace(quotedCommentRe.ReplaceAllString(p, ""))
		}
		toks := strings.Fields(p)
		if len(toks) == 0 {
			continue
		}
		el.Value = toks[0]
		for i := 1; i < len(toks)-1; i++ {
			if toks[i] == "timeout" {
				el.Timeout = toks[i+1]
			} else if toks[i] == "expires" {
				el.Expires = toks[i+1]
			}
		}
		out = append(out, el)
	}
	return out
}

// ParseRuleExprLine parses one nft rule expression string into a structured model.Rule.
func ParseRuleExprLine(fam model.Family, tbl, chain string, handle int, exprLine string) *model.Rule {
	orig := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(exprLine), ";"))
	r := &model.Rule{
		Family:  fam,
		Table:   tbl,
		Chain:   chain,
		Handle:  handle,
		RawExpr: orig,
	}

	work := orig

	// Extract comment "..."
	if m := quotedCommentRe.FindStringSubmatch(work); len(m) == 2 {
		r.Comment = m[1]
		work = strings.TrimSpace(quotedCommentRe.ReplaceAllString(work, ""))
	}

	// Extract log prefix "..."
	if m := logPrefixRe.FindStringSubmatch(work); len(m) == 2 {
		r.LogEnabled = true
		r.LogPrefix = m[1]
		work = strings.TrimSpace(logPrefixRe.ReplaceAllString(work, ""))
	}

	// Extract counter packets X bytes Y
	if m := counterStatsRe.FindStringSubmatch(work); len(m) == 3 {
		r.HasCounter = true
		pkts, _ := strconv.ParseUint(m[1], 10, 64)
		bts, _ := strconv.ParseUint(m[2], 10, 64)
		r.Counter = &model.PacketCounter{Packets: pkts, Bytes: bts}
		work = strings.TrimSpace(counterStatsRe.ReplaceAllString(work, ""))
	}

	// Extract dynamic set meter `add @name { ip saddr limit rate ... }`
	meterRe := regexp.MustCompile(`add\s+@(\S+)\s*\{\s*ip6?\s+saddr\s+limit\s+rate\s+([^}]+)\}`)
	if m := meterRe.FindStringSubmatch(work); len(m) == 3 {
		r.PerIPMeterName = m[1]
		r.RateLimit = strings.TrimSpace(m[2])
		work = strings.TrimSpace(meterRe.ReplaceAllString(work, ""))
	}

	tokens := tokenizeNFTExpr(work)
	unknown := false

	readVal := func(idx *int) (string, bool) {
		if *idx >= len(tokens) {
			return "", false
		}
		neg := ""
		if tokens[*idx] == "!=" {
			neg = "!= "
			*idx++
			if *idx >= len(tokens) {
				return "", false
			}
		}
		v := strings.Trim(tokens[*idx], "\"")
		if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") {
			v = strings.TrimSpace(strings.Trim(v, "{}"))
			v = strings.ReplaceAll(v, "\"", "")
		}
		*idx++
		return neg + v, true
	}

	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		switch tok {
		case "iifname", "iif":
			i++
			if v, ok := readVal(&i); ok {
				r.InIfaces = v
			}
		case "oifname", "oif":
			i++
			if v, ok := readVal(&i); ok {
				r.OutIfaces = v
			}
		case "ip", "ip6":
			if i+1 < len(tokens) {
				field := tokens[i+1]
				if field == "saddr" || field == "daddr" {
					r.AddrProto = tok
					i += 2
					if v, ok := readVal(&i); ok {
						if field == "saddr" {
							r.SrcAddr = v
						} else {
							r.DstAddr = v
						}
					}
					continue
				}
				if field == "protocol" || field == "nexthdr" {
					i += 2
					if v, ok := readVal(&i); ok {
						r.Protocol = v
					}
					continue
				}
			}
			unknown = true
			i++
		case "meta":
			if i+1 < len(tokens) && tokens[i+1] == "l4proto" {
				i += 2
				if v, ok := readVal(&i); ok {
					if strings.Contains(v, "tcp") && strings.Contains(v, "udp") {
						r.Protocol = "tcp+udp"
					} else if strings.Contains(v, "icmp") && strings.Contains(v, "ipv6-icmp") {
						r.Protocol = "icmp+icmpv6"
					} else {
						r.Protocol = strings.TrimSpace(v)
					}
				}
				continue
			}
			unknown = true
			i++
		case "tcp", "udp", "th":
			if i+1 < len(tokens) && (tokens[i+1] == "dport" || tokens[i+1] == "sport") {
				if tok != "th" && r.Protocol != "tcp+udp" {
					r.Protocol = tok
				}
				field := tokens[i+1]
				i += 2
				if v, ok := readVal(&i); ok {
					if field == "dport" {
						r.DstPorts = v
					} else {
						r.SrcPorts = v
					}
				}
				continue
			}
			unknown = true
			i++
		case "icmp", "icmpv6":
			if i+1 < len(tokens) && tokens[i+1] == "type" {
				r.Protocol = tok
				i += 2
				if v, ok := readVal(&i); ok {
					r.ICMPType = v
				}
				continue
			}
			unknown = true
			i++
		case "ct":
			if i+1 < len(tokens) && tokens[i+1] == "state" {
				i += 2
				if v, ok := readVal(&i); ok && !strings.HasPrefix(v, "!=") {
					var states []string
					for _, st := range strings.Split(v, ",") {
						st = strings.TrimSpace(st)
						if st != "" {
							states = append(states, st)
						}
					}
					r.CTStates = states
					continue
				}
			}
			unknown = true
			i++
		case "limit":
			if i+1 < len(tokens) && tokens[i+1] == "rate" {
				i += 2
				if i < len(tokens) && tokens[i] == "over" {
					r.RateLimitOver = true
					i++
				}
				var rlParts []string
				if i < len(tokens) {
					rlParts = append(rlParts, tokens[i])
					i++
				}
				if i+1 < len(tokens) && tokens[i] == "burst" {
					rlParts = append(rlParts, "burst", tokens[i+1])
					i += 2
					if i < len(tokens) && (tokens[i] == "packets" || tokens[i] == "bytes") {
						rlParts = append(rlParts, tokens[i])
						i++
					}
				}
				r.RateLimit = strings.Join(rlParts, " ")
				continue
			}
			unknown = true
			i++
		case "counter":
			r.HasCounter = true
			i++
		case "log":
			r.LogEnabled = true
			i++
		case "accept":
			r.Verdict = model.VerdictAccept
			i++
		case "drop":
			r.Verdict = model.VerdictDrop
			i++
		case "return":
			r.Verdict = model.VerdictReturn
			i++
		case "masquerade":
			r.Verdict = model.VerdictMasquerade
			i++
		case "reject":
			r.Verdict = model.VerdictReject
			i++
			if i < len(tokens) && tokens[i] == "with" {
				i++
				var rejParts []string
				for i < len(tokens) {
					rejParts = append(rejParts, tokens[i])
					i++
				}
				r.RejectWith = strings.Join(rejParts, " ")
			}
		case "jump", "goto":
			if tok == "jump" {
				r.Verdict = model.VerdictJump
			} else {
				r.Verdict = model.VerdictGoto
			}
			i++
			if i < len(tokens) {
				r.JumpTarget = tokens[i]
				i++
			}
		case "dnat", "snat":
			if tok == "dnat" {
				r.Verdict = model.VerdictDNAT
			} else {
				r.Verdict = model.VerdictSNAT
			}
			i++
			if i < len(tokens) && (tokens[i] == "ip" || tokens[i] == "ip6") {
				i++
			}
			if i < len(tokens) && tokens[i] == "to" {
				i++
			}
			if i < len(tokens) {
				r.NATTarget = tokens[i]
				i++
			}
		case "redirect":
			r.Verdict = model.VerdictRedirect
			i++
			if i < len(tokens) && tokens[i] == "to" {
				i++
			}
			if i < len(tokens) {
				r.NATTarget = tokens[i]
				i++
			}
		default:
			unknown = true
			i++
		}
	}

	if unknown {
		r.IsRawOnly = true
	}
	return r
}

// tokenizeNFTExpr splits an nft rule line into tokens while keeping `{ ... }` and `"..."` intact as single tokens.
func tokenizeNFTExpr(s string) []string {
	var out []string
	var cur strings.Builder
	braceDepth := 0
	inQuote := false

	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			inQuote = !inQuote
			cur.WriteByte(ch)
			continue
		}
		if !inQuote {
			if ch == '{' {
				braceDepth++
				cur.WriteByte(ch)
				continue
			}
			if ch == '}' && braceDepth > 0 {
				braceDepth--
				cur.WriteByte(ch)
				if braceDepth == 0 {
					flush()
				}
				continue
			}
			if braceDepth == 0 && (ch == ' ' || ch == '\t') {
				flush()
				continue
			}
		}
		cur.WriteByte(ch)
	}
	flush()
	return out
}
