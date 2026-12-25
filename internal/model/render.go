package model

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// ValidateIdentifier checks whether a table, chain, or set name is valid in nftables.
func ValidateIdentifier(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("名称不能为空 / Name cannot be empty")
	}
	if !identRe.MatchString(name) {
		return fmt.Errorf("名称 %q 不合法（需以字母或下划线开头，仅含字母/数字/_/-/.）", name)
	}
	return nil
}

// ShellQuoteNFT wraps a raw nft command line (`add rule ...`) into a safe shell CLI string (`sudo nft '...'`).
func ShellQuoteNFT(rawCmd string, useSudo bool) string {
	rawCmd = strings.TrimSpace(rawCmd)
	prefix := "nft"
	if useSudo {
		prefix = "sudo nft"
	}
	// If the command contains braces, semicolons, quotes, spaces with special shell tokens, wrap in single quotes
	needsSingleQuote := strings.ContainsAny(rawCmd, "{};!*$?<>|&\"\\")
	if !needsSingleQuote {
		return prefix + " " + rawCmd
	}
	escaped := strings.ReplaceAll(rawCmd, "'", `'\''`)
	return fmt.Sprintf("%s '%s'", prefix, escaped)
}

// DetectAddrFamily returns "ip6" if the address/CIDR/set expression looks like IPv6, otherwise "ip".
func DetectAddrFamily(expr string, tableFamily Family, table *Table) string {
	if tableFamily == FamilyIP {
		return "ip"
	}
	if tableFamily == FamilyIP6 {
		return "ip6"
	}
	clean := strings.TrimSpace(expr)
	clean = strings.TrimPrefix(clean, "!=")
	clean = strings.TrimPrefix(clean, "!")
	clean = strings.TrimSpace(clean)
	if strings.HasPrefix(clean, "@") && table != nil {
		setName := strings.TrimPrefix(clean, "@")
		if s := table.FindSet(setName); s != nil {
			if strings.Contains(s.KeyType, "ipv6") {
				return "ip6"
			}
			return "ip"
		}
	}
	// Check inside brace set `{ 2001:db8::1, ... }`
	clean = strings.Trim(clean, "{} ")
	first := strings.Split(clean, ",")[0]
	first = strings.TrimSpace(first)
	if strings.Contains(first, ":") {
		return "ip6"
	}
	return "ip"
}

// NormalizeListExpr formats comma-separated ports or IPs into nftables single value or `{ a, b }` set literal.
// Also preserves negation prefix `!= ` if the user wrote `!= 10.0.0.0/8` or `!10.0.0.0/8`.
func NormalizeListExpr(raw string) (negated bool, formatted string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false, ""
	}
	if strings.HasPrefix(s, "!=") {
		negated = true
		s = strings.TrimSpace(strings.TrimPrefix(s, "!="))
	} else if strings.HasPrefix(s, "!") {
		negated = true
		s = strings.TrimSpace(strings.TrimPrefix(s, "!"))
	}
	if strings.HasPrefix(s, "@") {
		return negated, s
	}
	s = strings.Trim(s, "{} ")
	parts := strings.Split(s, ",")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			cleaned = append(cleaned, p)
		}
	}
	if len(cleaned) == 0 {
		return false, ""
	}
	if len(cleaned) == 1 {
		return negated, cleaned[0]
	}
	return negated, "{ " + strings.Join(cleaned, ", ") + " }"
}

// FormatIfaceMatch formats interface matching (`iifname` / `oifname`).
func FormatIfaceMatch(key, raw string) string {
	neg, val := NormalizeListExpr(raw)
	if val == "" {
		return ""
	}
	// Quote single interface names containing wildcards or special chars like eth* or vlan.10
	if !strings.HasPrefix(val, "{") && !strings.HasPrefix(val, "\"") {
		val = fmt.Sprintf("%q", val)
	} else if strings.HasPrefix(val, "{") {
		inner := strings.Trim(val, "{} ")
		items := strings.Split(inner, ",")
		qItems := make([]string, 0, len(items))
		for _, it := range items {
			it = strings.Trim(strings.TrimSpace(it), "\"")
			if it != "" {
				qItems = append(qItems, fmt.Sprintf("%q", it))
			}
		}
		val = "{ " + strings.Join(qItems, ", ") + " }"
	}
	if neg {
		return fmt.Sprintf("%s != %s", key, val)
	}
	return fmt.Sprintf("%s %s", key, val)
}

// NormalizeRateLimit ensures rate limit expressions like "10/second" or "5/m" become valid nft syntax.
func NormalizeRateLimit(raw string, over bool) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "limit rate ")
	if strings.HasPrefix(s, "over ") {
		over = true
		s = strings.TrimSpace(strings.TrimPrefix(s, "over "))
	}
	// Expand shorthand units like 10/s, 5/m, 100/h, 1000/d
	replacements := map[string]string{
		"/s ":   "/second ",
		"/sec ": "/second ",
		"/m ":   "/minute ",
		"/min ": "/minute ",
		"/h ":   "/hour ",
		"/d ":   "/day ",
	}
	padded := s + " "
	for k, v := range replacements {
		if strings.Contains(padded, k) {
			padded = strings.Replace(padded, k, v, 1)
			break
		}
	}
	s = strings.TrimSpace(padded)
	// If user wrote "burst 10" without "packets" or "bytes", append "packets"
	if strings.Contains(s, "burst ") && !strings.HasSuffix(s, "packets") && !strings.HasSuffix(s, "bytes") {
		s += " packets"
	}
	if over {
		return "limit rate over " + s
	}
	return "limit rate " + s
}

// RenderRuleExpr builds the body of an nft rule (everything after `add rule <family> <table> <chain> `).
func (r *Rule) RenderRuleExpr(table *Table) string {
	if r.IsRawOnly && strings.TrimSpace(r.RawExpr) != "" {
		return strings.TrimSpace(r.RawExpr)
	}

	var parts []string

	// 1. Interfaces
	if m := FormatIfaceMatch("iifname", r.InIfaces); m != "" {
		parts = append(parts, m)
	}
	if m := FormatIfaceMatch("oifname", r.OutIfaces); m != "" {
		parts = append(parts, m)
	}

	// 2. Source & Destination L3 addresses
	if neg, val := NormalizeListExpr(r.SrcAddr); val != "" {
		af := r.AddrProto
		if af == "" {
			af = DetectAddrFamily(r.SrcAddr, r.Family, table)
		}
		if neg {
			parts = append(parts, fmt.Sprintf("%s saddr != %s", af, val))
		} else {
			parts = append(parts, fmt.Sprintf("%s saddr %s", af, val))
		}
	}
	if neg, val := NormalizeListExpr(r.DstAddr); val != "" {
		af := r.AddrProto
		if af == "" {
			af = DetectAddrFamily(r.DstAddr, r.Family, table)
		}
		if neg {
			parts = append(parts, fmt.Sprintf("%s daddr != %s", af, val))
		} else {
			parts = append(parts, fmt.Sprintf("%s daddr %s", af, val))
		}
	}

	// 3. Protocol & Ports
	proto := strings.ToLower(strings.TrimSpace(r.Protocol))
	sNeg, sPort := NormalizeListExpr(r.SrcPorts)
	dNeg, dPort := NormalizeListExpr(r.DstPorts)

	switch proto {
	case "tcp", "udp":
		hasPort := false
		if sPort != "" {
			hasPort = true
			op := " "
			if sNeg {
				op = " != "
			}
			parts = append(parts, fmt.Sprintf("%s sport%s%s", proto, op, sPort))
		}
		if dPort != "" {
			hasPort = true
			op := " "
			if dNeg {
				op = " != "
			}
			parts = append(parts, fmt.Sprintf("%s dport%s%s", proto, op, dPort))
		}
		if !hasPort {
			if r.Family == FamilyIP {
				parts = append(parts, fmt.Sprintf("ip protocol %s", proto))
			} else {
				parts = append(parts, fmt.Sprintf("meta l4proto %s", proto))
			}
		}

	case "tcp+udp", "both":
		parts = append(parts, "meta l4proto { tcp, udp }")
		if sPort != "" {
			op := " "
			if sNeg {
				op = " != "
			}
			parts = append(parts, fmt.Sprintf("th sport%s%s", op, sPort))
		}
		if dPort != "" {
			op := " "
			if dNeg {
				op = " != "
			}
			parts = append(parts, fmt.Sprintf("th dport%s%s", op, dPort))
		}

	case "icmp":
		if r.ICMPType != "" {
			_, tVal := NormalizeListExpr(r.ICMPType)
			parts = append(parts, fmt.Sprintf("icmp type %s", tVal))
		} else if r.Family == FamilyIP {
			parts = append(parts, "ip protocol icmp")
		} else {
			parts = append(parts, "meta l4proto icmp")
		}

	case "icmpv6", "ipv6-icmp":
		if r.ICMPType != "" {
			_, tVal := NormalizeListExpr(r.ICMPType)
			parts = append(parts, fmt.Sprintf("icmpv6 type %s", tVal))
		} else if r.Family == FamilyIP6 {
			parts = append(parts, "ip6 nexthdr ipv6-icmp")
		} else {
			parts = append(parts, "meta l4proto ipv6-icmp")
		}

	case "icmp+icmpv6", "ping":
		parts = append(parts, "meta l4proto { icmp, ipv6-icmp }")

	default:
		// If ports were provided without selecting protocol, default to tcp
		if sPort != "" || dPort != "" {
			if sPort != "" {
				op := " "
				if sNeg {
					op = " != "
				}
				parts = append(parts, fmt.Sprintf("tcp sport%s%s", op, sPort))
			}
			if dPort != "" {
				op := " "
				if dNeg {
					op = " != "
				}
				parts = append(parts, fmt.Sprintf("tcp dport%s%s", op, dPort))
			}
		}
	}

	// 4. Connection Tracking State
	if len(r.CTStates) > 0 {
		if len(r.CTStates) == 1 {
			parts = append(parts, "ct state "+r.CTStates[0])
		} else {
			parts = append(parts, "ct state { "+strings.Join(r.CTStates, ", ")+" }")
		}
	}

	// 5. Dynamic Per-IP Rate Meter or Global Rate Limit
	if r.PerIPMeterName != "" && r.RateLimit != "" {
		rl := NormalizeRateLimit(r.RateLimit, r.RateLimitOver)
		af := "ip"
		if r.Family == FamilyIP6 {
			af = "ip6"
		}
		parts = append(parts, fmt.Sprintf("add @%s { %s saddr %s }", r.PerIPMeterName, af, rl))
	} else if r.RateLimit != "" {
		parts = append(parts, NormalizeRateLimit(r.RateLimit, r.RateLimitOver))
	}

	// 6. Counter & Log (placed before terminal verdict!)
	if r.HasCounter {
		parts = append(parts, "counter")
	}
	if r.LogEnabled {
		if strings.TrimSpace(r.LogPrefix) != "" {
			parts = append(parts, fmt.Sprintf("log prefix %q", r.LogPrefix))
		} else {
			parts = append(parts, "log")
		}
	}

	// 7. Terminal Verdict / NAT Statement
	switch r.Verdict {
	case VerdictAccept:
		parts = append(parts, "accept")
	case VerdictDrop:
		parts = append(parts, "drop")
	case VerdictReturn:
		parts = append(parts, "return")
	case VerdictReject:
		if strings.TrimSpace(r.RejectWith) != "" {
			parts = append(parts, "reject with "+strings.TrimSpace(r.RejectWith))
		} else {
			parts = append(parts, "reject")
		}
	case VerdictJump:
		if r.JumpTarget != "" {
			parts = append(parts, "jump "+r.JumpTarget)
		}
	case VerdictGoto:
		if r.JumpTarget != "" {
			parts = append(parts, "goto "+r.JumpTarget)
		}
	case VerdictMasquerade:
		parts = append(parts, "masquerade")
	case VerdictRedirect:
		target := strings.TrimSpace(r.NATTarget)
		if target != "" {
			if !strings.HasPrefix(target, ":") {
				target = ":" + target
			}
			parts = append(parts, "redirect to "+target)
		} else {
			parts = append(parts, "redirect")
		}
	case VerdictDNAT, VerdictSNAT:
		target := strings.TrimSpace(r.NATTarget)
		verb := string(r.Verdict)
		if r.Family == FamilyInet && target != "" && !strings.HasPrefix(target, ":") {
			// In `inet` tables, dnat/snat to an IP requires `dnat ip to ...` or `dnat ip6 to ...`
			af := "ip"
			if strings.HasPrefix(target, "[") || strings.Count(target, ":") > 1 {
				af = "ip6"
			}
			parts = append(parts, fmt.Sprintf("%s %s to %s", verb, af, target))
		} else if target != "" {
			parts = append(parts, fmt.Sprintf("%s to %s", verb, target))
		}
	}

	// 8. Rule Comment
	if strings.TrimSpace(r.Comment) != "" {
		parts = append(parts, fmt.Sprintf("comment %q", strings.TrimSpace(r.Comment)))
	}

	return strings.Join(parts, " ")
}

// RenderAddCommand returns the raw nft command (`add rule <family> <table> <chain> ...`).
func (r *Rule) RenderAddCommand(verb string, positionHandle int, table *Table) string {
	if verb == "" {
		verb = "add"
	}
	pos := ""
	if (verb == "insert" || verb == "add") && positionHandle > 0 {
		pos = fmt.Sprintf(" position %d", positionHandle)
	} else if verb == "replace" && r.Handle > 0 {
		pos = fmt.Sprintf(" handle %d", r.Handle)
	}
	expr := r.RenderRuleExpr(table)
	return fmt.Sprintf("%s rule %s %s %s%s %s", verb, r.Family, r.Table, r.Chain, pos, expr)
}

// RenderDeleteCommand returns `delete rule <family> <table> <chain> handle <id>`.
func (r *Rule) RenderDeleteCommand() string {
	if r.Handle > 0 {
		return fmt.Sprintf("delete rule %s %s %s handle %d", r.Family, r.Table, r.Chain, r.Handle)
	}
	return fmt.Sprintf("# (规则尚未分配内核 handle) rule: %s %s %s", r.Family, r.Table, r.Chain)
}

// Validate checks a Rule before staging to prevent invalid nftables syntax.
func (r *Rule) Validate() error {
	if (r.Verdict == VerdictJump || r.Verdict == VerdictGoto) && strings.TrimSpace(r.JumpTarget) == "" {
		return fmt.Errorf("选择 jump/goto 时必须填写目标子链名称 (Target Chain)")
	}
	if (r.Verdict == VerdictDNAT || r.Verdict == VerdictSNAT) && strings.TrimSpace(r.NATTarget) == "" {
		return fmt.Errorf("选择 DNAT/SNAT 时必须填写转换目标地址 (如 192.168.1.10:80)")
	}
	if r.Verdict == VerdictDNAT && strings.Contains(r.NATTarget, ":") {
		p := strings.ToLower(strings.TrimSpace(r.Protocol))
		if p != "tcp" && p != "udp" && p != "tcp+udp" && strings.TrimSpace(r.DstPorts) == "" {
			return fmt.Errorf("DNAT 指定目标端口时，必须选择 TCP 或 UDP 协议")
		}
	}
	for _, portField := range []struct {
		label string
		val   string
	}{
		{"目标端口", r.DstPorts},
		{"源端口", r.SrcPorts},
	} {
		if err := ValidatePortExpr(portField.val); err != nil {
			return fmt.Errorf("%s格式错误: %w", portField.label, err)
		}
	}
	for _, ipField := range []struct {
		label string
		val   string
	}{
		{"源地址", r.SrcAddr},
		{"目标地址", r.DstAddr},
	} {
		if err := ValidateAddrExpr(ipField.val); err != nil {
			return fmt.Errorf("%s格式错误: %w", ipField.label, err)
		}
	}
	expr := r.RenderRuleExpr(nil)
	if strings.TrimSpace(expr) == "" {
		return fmt.Errorf("规则内容不能为空，请至少设置一个匹配条件或动作")
	}
	return nil
}

// ValidatePortExpr validates single port (`80`), list (`80, 443`), range (`8000-8010`), or `@set`.
func ValidatePortExpr(raw string) error {
	_, val := NormalizeListExpr(raw)
	if val == "" || strings.HasPrefix(val, "@") {
		return nil
	}
	inner := strings.Trim(val, "{} ")
	for _, item := range strings.Split(inner, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "-") {
			bounds := strings.SplitN(item, "-", 2)
			p1, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			p2, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || p1 < 1 || p2 > 65535 || p1 > p2 {
				return fmt.Errorf("无效端口范围 %q (应如 8000-8010)", item)
			}
			continue
		}
		p, err := strconv.Atoi(item)
		if err != nil {
			// Allow well-known service names like ssh, http, https, domain
			if !identRe.MatchString(item) {
				return fmt.Errorf("无效端口号 %q", item)
			}
			continue
		}
		if p < 1 || p > 65535 {
			return fmt.Errorf("端口号 %d 超出范围 (1-65535)", p)
		}
	}
	return nil
}

// ValidateAddrExpr validates IP, CIDR, IP range, or `@set`.
func ValidateAddrExpr(raw string) error {
	_, val := NormalizeListExpr(raw)
	if val == "" || strings.HasPrefix(val, "@") {
		return nil
	}
	inner := strings.Trim(val, "{} ")
	for _, item := range strings.Split(inner, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "-") {
			bounds := strings.SplitN(item, "-", 2)
			if net.ParseIP(strings.TrimSpace(bounds[0])) == nil || net.ParseIP(strings.TrimSpace(bounds[1])) == nil {
				return fmt.Errorf("无效 IP 范围 %q", item)
			}
			continue
		}
		if strings.Contains(item, "/") {
			if _, _, err := net.ParseCIDR(item); err != nil {
				return fmt.Errorf("无效网段 CIDR %q", item)
			}
			continue
		}
		if net.ParseIP(item) == nil {
			return fmt.Errorf("无效 IP 地址 %q (集合引用请加 @ 前缀)", item)
		}
	}
	return nil
}

// ExplainHuman translates a rule into plain, natural Chinese or English so users never have to decode nft jargon.
func (r *Rule) ExplainHuman(lang string) string {
	if r.IsRawOnly && r.RawExpr != "" {
		if lang == "en" {
			return "Custom raw nftables rule: " + r.RawExpr
		}
		return "原生自定义规则: " + r.RawExpr
	}

	if lang == "en" {
		var conds []string
		if r.InIfaces != "" {
			conds = append(conds, "in "+r.InIfaces)
		}
		if r.OutIfaces != "" {
			conds = append(conds, "out "+r.OutIfaces)
		}
		if r.SrcAddr != "" {
			conds = append(conds, "from "+r.SrcAddr)
		}
		if r.DstAddr != "" {
			conds = append(conds, "to "+r.DstAddr)
		}
		if r.Protocol != "" {
			conds = append(conds, strings.ToUpper(r.Protocol))
		}
		if r.DstPorts != "" {
			conds = append(conds, "dport "+r.DstPorts)
		}
		if r.SrcPorts != "" {
			conds = append(conds, "sport "+r.SrcPorts)
		}
		if len(r.CTStates) > 0 {
			conds = append(conds, "state="+strings.Join(r.CTStates, ","))
		}
		if r.RateLimit != "" {
			conds = append(conds, "rate "+r.RateLimit)
		}
		condText := "all traffic"
		if len(conds) > 0 {
			condText = strings.Join(conds, ", ")
		}
		action := strings.ToUpper(string(r.Verdict))
		if action == "" {
			action = "COUNT/LOG ONLY"
		}
		if r.NATTarget != "" {
			action += " -> " + r.NATTarget
		}
		if r.JumpTarget != "" {
			action += " -> " + r.JumpTarget
		}
		return fmt.Sprintf("[%s] Match %s", action, condText)
	}

	var conds []string
	if r.InIfaces != "" {
		conds = append(conds, "入口网卡 "+r.InIfaces)
	}
	if r.OutIfaces != "" {
		conds = append(conds, "出口网卡 "+r.OutIfaces)
	}
	if r.SrcAddr != "" {
		conds = append(conds, "源地址 "+r.SrcAddr)
	}
	if r.DstAddr != "" {
		conds = append(conds, "目标地址 "+r.DstAddr)
	}
	if r.Protocol != "" {
		conds = append(conds, "协议 "+strings.ToUpper(r.Protocol))
	}
	if r.DstPorts != "" {
		conds = append(conds, "目标端口 "+r.DstPorts)
	}
	if r.SrcPorts != "" {
		conds = append(conds, "源端口 "+r.SrcPorts)
	}
	if len(r.CTStates) > 0 {
		conds = append(conds, "连接状态("+strings.Join(r.CTStates, ",")+")")
	}
	if r.RateLimit != "" {
		if r.PerIPMeterName != "" {
			conds = append(conds, "单IP限速 "+r.RateLimit)
		} else {
			conds = append(conds, "全局限速 "+r.RateLimit)
		}
	}

	var action string
	switch r.Verdict {
	case VerdictAccept:
		action = "允许放行 (ACCEPT)"
	case VerdictDrop:
		action = "静默丢弃 (DROP)"
	case VerdictReject:
		action = "拒绝并回执 (REJECT)"
	case VerdictReturn:
		action = "返回上级链 (RETURN)"
	case VerdictJump:
		action = "跳转至子链 " + r.JumpTarget
	case VerdictGoto:
		action = "直达子链 " + r.JumpTarget
	case VerdictDNAT:
		action = "目标端口转发 (DNAT) -> " + r.NATTarget
	case VerdictSNAT:
		action = "源地址转换 (SNAT) -> " + r.NATTarget
	case VerdictMasquerade:
		action = "动态源地址伪装共享上网 (MASQUERADE)"
	case VerdictRedirect:
		action = "重定向至本机端口 " + r.NATTarget
	default:
		action = "仅统计/记录日志 (继续后续规则)"
	}

	var extras []string
	if r.HasCounter {
		extras = append(extras, "开启流量计数")
	}
	if r.LogEnabled {
		extras = append(extras, "写内核日志")
	}
	extraStr := ""
	if len(extras) > 0 {
		extraStr = " [" + strings.Join(extras, " + ") + "]"
	}

	if len(conds) == 0 {
		return fmt.Sprintf("对【所有流量】执行：%s%s", action, extraStr)
	}
	return fmt.Sprintf("当匹配【%s】时 → %s%s", strings.Join(conds, " 且 "), action, extraStr)
}

// RenderAddChainCommand generates `add chain <family> <table> <name> [{ type ...; }]`.
func (c *Chain) RenderAddChainCommand() string {
	if !c.IsBaseChain() {
		return fmt.Sprintf("add chain %s %s %s", c.Family, c.Table, c.Name)
	}
	var spec []string
	hookPart := fmt.Sprintf("type %s hook %s", c.Type, c.Hook)
	if c.Device != "" && (c.Hook == HookIngress || c.Hook == HookEgress) {
		hookPart += fmt.Sprintf(" device %q", c.Device)
	}
	hookPart += fmt.Sprintf(" priority %d;", c.Priority)
	spec = append(spec, hookPart)
	if c.Policy != "" && c.Type != ChainTypeNAT {
		spec = append(spec, fmt.Sprintf("policy %s;", c.Policy))
	}
	return fmt.Sprintf("add chain %s %s %s { %s }", c.Family, c.Table, c.Name, strings.Join(spec, " "))
}

// RenderAddSetCommand generates `add set <family> <table> <name> { type ...; }`.
func (s *Set) RenderAddSetCommand() string {
	var spec []string
	keyType := s.KeyType
	if keyType == "" {
		keyType = "ipv4_addr"
	}
	spec = append(spec, fmt.Sprintf("type %s;", keyType))
	if len(s.Flags) > 0 {
		spec = append(spec, fmt.Sprintf("flags %s;", strings.Join(s.Flags, ", ")))
	}
	if s.Timeout != "" {
		spec = append(spec, fmt.Sprintf("timeout %s;", s.Timeout))
	}
	if s.MaxSize > 0 {
		spec = append(spec, fmt.Sprintf("size %d;", s.MaxSize))
	}
	return fmt.Sprintf("add set %s %s %s { %s }", s.Family, s.Table, s.Name, strings.Join(spec, " "))
}

// RenderElementsLiteral formats a slice of SetElement into `{ 1.2.3.4, 10.0.0.0/8 timeout 1h }`.
func RenderElementsLiteral(elems []SetElement) string {
	items := make([]string, 0, len(elems))
	for _, el := range elems {
		v := strings.TrimSpace(el.Value)
		if v == "" {
			continue
		}
		if el.Timeout != "" {
			v += " timeout " + el.Timeout
		}
		if el.Comment != "" {
			v += fmt.Sprintf(" comment %q", el.Comment)
		}
		items = append(items, v)
	}
	if len(items) == 0 {
		return ""
	}
	return "{ " + strings.Join(items, ", ") + " }"
}

// RenderDeclarativeScript renders the full Ruleset as a clean `/etc/nftables.conf` declarative script.
func (rs *Ruleset) RenderDeclarativeScript(includeFlushAll bool) string {
	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Generated by lazynft — Cross-Platform Visual nftables TUI\n\n")
	if includeFlushAll {
		b.WriteString("flush ruleset\n\n")
	}
	if rs == nil || len(rs.Tables) == 0 {
		b.WriteString("# (当前无规则表 / Empty ruleset)\n")
		return b.String()
	}

	for ti, t := range rs.Tables {
		if ti > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "table %s %s {\n", t.Family, t.Name)
		if len(t.Flags) > 0 {
			fmt.Fprintf(&b, "\tflags %s;\n", strings.Join(t.Flags, ", "))
		}

		// Render Sets first so rules referencing @set_name resolve cleanly!
		for _, s := range t.Sets {
			fmt.Fprintf(&b, "\tset %s {\n", s.Name)
			kt := s.KeyType
			if kt == "" {
				kt = "ipv4_addr"
			}
			fmt.Fprintf(&b, "\t\ttype %s\n", kt)
			if len(s.Flags) > 0 {
				fmt.Fprintf(&b, "\t\tflags %s\n", strings.Join(s.Flags, ", "))
			}
			if s.Timeout != "" {
				fmt.Fprintf(&b, "\t\ttimeout %s\n", s.Timeout)
			}
			if s.MaxSize > 0 {
				fmt.Fprintf(&b, "\t\tsize %d\n", s.MaxSize)
			}
			if len(s.Elements) > 0 && !s.IsDynamic {
				lit := RenderElementsLiteral(s.Elements)
				if lit != "" {
					fmt.Fprintf(&b, "\t\telements = %s\n", lit)
				}
			}
			b.WriteString("\t}\n\n")
		}

		// Render Chains
		for ci, c := range t.Chains {
			if ci > 0 {
				b.WriteString("\n")
			}
			fmt.Fprintf(&b, "\tchain %s {\n", c.Name)
			if c.IsBaseChain() {
				hookLine := fmt.Sprintf("\t\ttype %s hook %s", c.Type, c.Hook)
				if c.Device != "" && (c.Hook == HookIngress || c.Hook == HookEgress) {
					hookLine += fmt.Sprintf(" device %q", c.Device)
				}
				hookLine += fmt.Sprintf(" priority %d;", c.Priority)
				if c.Policy != "" && c.Type != ChainTypeNAT {
					hookLine += fmt.Sprintf(" policy %s;", c.Policy)
				}
				b.WriteString(hookLine + "\n")
			}
			for _, r := range c.Rules {
				expr := r.RenderRuleExpr(t)
				if expr != "" {
					fmt.Fprintf(&b, "\t\t%s\n", expr)
				}
			}
			b.WriteString("\t}\n")
		}

		b.WriteString("}\n")
	}
	return b.String()
}
