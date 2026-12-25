package model

import (
	"fmt"
	"strings"
)

// WizardID identifies one of the built-in zero-syntax scenario wizards.
type WizardID string

const (
	WizardOpenPort        WizardID = "open_port"
	WizardBlockPort       WizardID = "block_port"
	WizardBanIP           WizardID = "ban_ip"
	WizardAllowIP         WizardID = "allow_ip"
	WizardPortForward     WizardID = "port_forward"
	WizardNATGateway      WizardID = "nat_gateway"
	WizardSSHRateGuard    WizardID = "ssh_guard"
	WizardTplWebServer    WizardID = "tpl_webserver"
	WizardTplDockerSafe   WizardID = "tpl_docker_safe"
	WizardTplWireGuard    WizardID = "tpl_wireguard"
	WizardTplWorkstation  WizardID = "tpl_workstation"
)

// WizardField describes one input field in a Quick Scenario Wizard.
type WizardField struct {
	Key           string
	LabelCN       string
	LabelEN       string
	Placeholder   string
	DefaultValue  string
	Options       []string // If non-empty, rendered as a cycle selector instead of free text
}

// WizardSpec defines a Quick Scenario Wizard shown in Tab 2.
type WizardSpec struct {
	ID       WizardID
	Icon     string
	Category string // "quick" or "template"
	TitleCN  string
	TitleEN  string
	DescCN   string
	DescEN   string
	Fields   []WizardField
}

// AllWizards returns all built-in scenario wizards & baseline templates.
func AllWizards() []WizardSpec {
	return []WizardSpec{
		{
			ID:       WizardOpenPort,
			Icon:     "🔓",
			Category: "quick",
			TitleCN:  "一键开放服务端口 (Open Port)",
			TitleEN:  "Open Service Port(s)",
			DescCN:   "自动创建表/入站链（若不存在），放行指定 TCP/UDP 端口（支持多端口如 80, 443 或范围 8000-8010）",
			DescEN:   "Ensure inet filter input chain exists and accept incoming traffic on specified TCP/UDP port(s)",
			Fields: []WizardField{
				{Key: "ports", LabelCN: "开放端口", LabelEN: "Ports", Placeholder: "如 80, 443 或 8000-8010", DefaultValue: "80, 443"},
				{Key: "proto", LabelCN: "传输协议", LabelEN: "Protocol", DefaultValue: "tcp", Options: []string{"tcp", "udp", "tcp+udp"}},
				{Key: "src", LabelCN: "限制源IP(可选)", LabelEN: "Source IP/CIDR (optional)", Placeholder: "留空允许所有，或如 10.0.0.0/8", DefaultValue: ""},
				{Key: "comment", LabelCN: "规则备注", LabelEN: "Comment", Placeholder: "Allow Web HTTP/HTTPS", DefaultValue: "Allow service port"},
			},
		},
		{
			ID:       WizardBanIP,
			Icon:     "🚫",
			Category: "quick",
			TitleCN:  "封禁恶意 IP / 网段黑名单 (Ban IP/CIDR)",
			TitleEN:  "Ban IP / CIDR via Set Blacklist",
			DescCN:   "使用高性能 nft 命名集合 @blacklist 批量封禁 IP 或网段，支持设置自动解封过期时间 (如 1h, 24h)",
			DescEN:   "Create/update @blacklist interval set with optional auto-expiry timeout and high-priority drop rule",
			Fields: []WizardField{
				{Key: "ips", LabelCN: "封禁 IP/网段", LabelEN: "IPs or CIDRs", Placeholder: "多个用逗号分隔: 198.51.100.7, 203.0.113.0/24", DefaultValue: "198.51.100.7"},
				{Key: "timeout", LabelCN: "封禁时长(可选)", LabelEN: "Expiry Timeout (optional)", Placeholder: "留空永久封禁，或如 30m, 1h, 24h, 7d", DefaultValue: "24h"},
				{Key: "table", LabelCN: "目标表名", LabelEN: "Target Table", DefaultValue: "filter", Placeholder: "filter"},
			},
		},
		{
			ID:       WizardAllowIP,
			Icon:     "✅",
			Category: "quick",
			TitleCN:  "添加信任白名单 IP / 网段 (Whitelist IP)",
			TitleEN:  "Allow Trusted Admin IP / CIDR",
			DescCN:   "在入站链最顶部插入高优先级放行规则，确保运维管理 IP 永不被后续规则误封",
			DescEN:   "Insert top-priority accept rule for trusted management IP or subnet",
			Fields: []WizardField{
				{Key: "ips", LabelCN: "信任 IP/网段", LabelEN: "Trusted IP/CIDR", Placeholder: "如 10.0.0.0/8, 192.168.1.0/24", DefaultValue: "10.0.0.0/8"},
				{Key: "ports", LabelCN: "限定端口(可选)", LabelEN: "Ports (optional)", Placeholder: "留空放行全端口，或如 22, 6443", DefaultValue: ""},
				{Key: "comment", LabelCN: "备注", LabelEN: "Comment", DefaultValue: "Trusted admin network"},
			},
		},
		{
			ID:       WizardPortForward,
			Icon:     "🔀",
			Category: "quick",
			TitleCN:  "端口转发 / 内网穿透映射 (DNAT Port Forward)",
			TitleEN:  "Port Forwarding (DNAT + Forward + Masquerade)",
			DescCN:   "自动配置 prerouting DNAT + forward 转发放行 + postrouting 回包伪装（一次配齐 nft 端口转发三件套！）",
			DescEN:   "Configure prerouting DNAT, forward filter accept, and optional postrouting masquerade in one shot",
			Fields: []WizardField{
				{Key: "listen_port", LabelCN: "本机监听端口", LabelEN: "Local Listen Port", Placeholder: "如 8080", DefaultValue: "8080"},
				{Key: "target", LabelCN: "转发目标地址:端口", LabelEN: "Target IP:Port", Placeholder: "如 192.168.1.50:80", DefaultValue: "192.168.1.50:80"},
				{Key: "proto", LabelCN: "协议", LabelEN: "Protocol", DefaultValue: "tcp", Options: []string{"tcp", "udp"}},
				{Key: "in_iface", LabelCN: "入口网卡(可选)", LabelEN: "WAN Interface (optional)", Placeholder: "留空不限，或如 eth0", DefaultValue: ""},
				{Key: "masq", LabelCN: "开启回包SNAT伪装", LabelEN: "Enable Masquerade", DefaultValue: "yes", Options: []string{"yes", "no"}},
			},
		},
		{
			ID:       WizardSSHRateGuard,
			Icon:     "🛡️",
			Category: "quick",
			TitleCN:  "SSH / 端口防暴力破解限速 (Per-IP Rate Guard)",
			TitleEN:  "SSH / Port Brute-Force Rate Limiter",
			DescCN:   "基于内核动态集合按单源 IP 统计新建连接速率，超速自动丢弃，正常连接零影响",
			DescEN:   "Per-source-IP dynamic nftables set meter restricting new connection rate and dropping brute-force bursts",
			Fields: []WizardField{
				{Key: "port", LabelCN: "保护端口", LabelEN: "Protected Port", Placeholder: "22", DefaultValue: "22"},
				{Key: "rate", LabelCN: "单IP新建上限", LabelEN: "Max New Conn Rate", DefaultValue: "6/minute burst 10 packets", Options: []string{"6/minute burst 10 packets", "12/minute burst 15 packets", "30/minute burst 30 packets", "5/second burst 10 packets"}},
			},
		},
		{
			ID:       WizardNATGateway,
			Icon:     "🌐",
			Category: "quick",
			TitleCN:  "软路由 / VPN 共享上网网关 (NAT Masquerade)",
			TitleEN:  "Router / VPN NAT Masquerade Gateway",
			DescCN:   "为内网网段或 VPN 子网 (如 WireGuard 10.8.0.0/24) 开启出口 NAT 伪装与双向状态转发",
			DescEN:   "Enable postrouting masquerade on WAN interface and stateful forwarding for LAN/VPN subnet",
			Fields: []WizardField{
				{Key: "wan_iface", LabelCN: "公网出口网卡", LabelEN: "WAN Outbound Interface", Placeholder: "如 eth0 或 ens3", DefaultValue: "eth0"},
				{Key: "lan_cidr", LabelCN: "内网/VPN网段", LabelEN: "LAN/VPN Subnet CIDR", Placeholder: "如 10.8.0.0/24 或 192.168.10.0/24", DefaultValue: "10.8.0.0/24"},
			},
		},
		{
			ID:       WizardTplWebServer,
			Icon:     "🚀",
			Category: "template",
			TitleCN:  "Web 服务器安全基线模板 (Web Server Baseline)",
			TitleEN:  "Production Web Server Firewall Baseline",
			DescCN:   "含回环放行、已建立连接放行、无效包丢弃、ICMP/IPv6 NDP 安全放行、SSH 限速保护 + 80/443 开放，默认策略 DROP",
			DescEN:   "Complete dual-stack inet filter baseline: loopback, ct state, safe ICMP/ICMPv6 NDP, SSH + 80/443, default DROP",
			Fields: []WizardField{
				{Key: "ssh_port", LabelCN: "SSH 管理端口", LabelEN: "SSH Port (prevent lockout!)", Placeholder: "22", DefaultValue: "22"},
				{Key: "web_ports", LabelCN: "开放业务端口", LabelEN: "Public TCP Ports", Placeholder: "80, 443", DefaultValue: "80, 443"},
				{Key: "table", LabelCN: "表名称", LabelEN: "Table Name", DefaultValue: "filter"},
			},
		},
		{
			ID:       WizardTplDockerSafe,
			Icon:     "🐳",
			Category: "template",
			TitleCN:  "Docker 宿主机无损兼容防火墙 (Docker-Safe Host)",
			TitleEN:  "Docker-Compatible Host Input Firewall",
			DescCN:   "使用独立命名表 inet host_guard 仅接管本机 input 入站安全，绝不执行 flush ruleset，不破坏 Docker 容器网络与端口映射！",
			DescEN:   "Isolated inet host_guard table securing host input without flushing or breaking Docker's own nat/forward chains",
			Fields: []WizardField{
				{Key: "ssh_port", LabelCN: "宿主机 SSH 端口", LabelEN: "Host SSH Port", DefaultValue: "22"},
				{Key: "extra_ports", LabelCN: "宿主机直连端口", LabelEN: "Extra Host TCP Ports", DefaultValue: "80, 443"},
				{Key: "docker_iface", LabelCN: "信任容器网桥", LabelEN: "Trusted Bridge Iface", DefaultValue: "docker0"},
			},
		},
		{
			ID:       WizardTplWireGuard,
			Icon:     "🔐",
			Category: "template",
			TitleCN:  "WireGuard VPN 服务端全套模板 (WireGuard Server)",
			TitleEN:  "WireGuard VPN Server + NAT Forwarding",
			DescCN:   "一键配置 UDP 51820 入站放行、wg0 虚拟网卡双向转发、公网出口 Masquerade 及主机基础防护",
			DescEN:   "Full WireGuard UDP port accept, wg0 forwarding, WAN masquerade, and host protection",
			Fields: []WizardField{
				{Key: "wg_port", LabelCN: "WireGuard UDP端口", LabelEN: "WireGuard UDP Port", DefaultValue: "51820"},
				{Key: "wg_iface", LabelCN: "WireGuard 网卡", LabelEN: "WireGuard Interface", DefaultValue: "wg0"},
				{Key: "wan_iface", LabelCN: "公网网卡", LabelEN: "WAN Interface", DefaultValue: "eth0"},
				{Key: "ssh_port", LabelCN: "SSH 端口", LabelEN: "SSH Port", DefaultValue: "22"},
			},
		},
		{
			ID:       WizardTplWorkstation,
			Icon:     "💻",
			Category: "template",
			TitleCN:  "个人工作站隐身防护模板 (Stealth Workstation)",
			TitleEN:  "Stealth Workstation / Laptop Firewall",
			DescCN:   "本机主动出站全部自由访问，外部未请求的入站扫描与探测全部静默丢弃 (DROP)",
			DescEN:   "Allow all outbound and established return traffic; silently drop all unsolicited inbound connections",
			Fields: []WizardField{
				{Key: "allow_lan_ping", LabelCN: "允许 Ping 响应", LabelEN: "Allow ICMP Ping", DefaultValue: "yes", Options: []string{"yes", "no"}},
			},
		},
	}
}

// BuildWizardCommands validates wizard inputs and generates an atomic StagedOp.
func BuildWizardCommands(id WizardID, vals map[string]string, rs *Ruleset) (StagedOp, error) {
	get := func(k, def string) string {
		if v, ok := vals[k]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return def
	}

	var cmds []string
	var sumCN, sumEN, warn string

	switch id {
	case WizardOpenPort:
		ports := get("ports", "")
		if ports == "" {
			return StagedOp{}, fmt.Errorf("请填写要开放的端口号")
		}
		if err := ValidatePortExpr(ports); err != nil {
			return StagedOp{}, err
		}
		proto := get("proto", "tcp")
		src := strings.TrimSpace(vals["src"])
		if err := ValidateAddrExpr(src); err != nil {
			return StagedOp{}, err
		}
		comment := get("comment", "Allow port "+ports)

		// Ensure table inet filter & input chain exist (idempotent in nftables!)
		cmds = append(cmds,
			"add table inet filter",
			"add chain inet filter input { type filter hook input priority 0; }",
		)
		r := &Rule{
			Family:     FamilyInet,
			Table:      "filter",
			Chain:      "input",
			SrcAddr:    src,
			Protocol:   proto,
			DstPorts:   ports,
			HasCounter: true,
			Verdict:    VerdictAccept,
			Comment:    comment,
		}
		cmds = append(cmds, r.RenderAddCommand("add", 0, nil))
		sumCN = fmt.Sprintf("开放端口 %s (%s)", ports, strings.ToUpper(proto))
		sumEN = fmt.Sprintf("Open port(s) %s (%s)", ports, strings.ToUpper(proto))

	case WizardBanIP:
		ips := get("ips", "")
		if ips == "" {
			return StagedOp{}, fmt.Errorf("请填写要封禁的 IP 或网段")
		}
		if err := ValidateAddrExpr(ips); err != nil {
			return StagedOp{}, err
		}
		timeout := strings.TrimSpace(vals["timeout"])
		tbl := get("table", "filter")
		if err := ValidateIdentifier(tbl); err != nil {
			return StagedOp{}, err
		}
		isV6 := strings.Contains(ips, ":")
		setName := "blacklist_v4"
		keyType := "ipv4_addr"
		af := "ip"
		if isV6 {
			setName = "blacklist_v6"
			keyType = "ipv6_addr"
			af = "ip6"
		}

		flags := []string{"interval"}
		// Check if existing set already exists without timeout flag
		var existingSet *Set
		if t := rs.FindTable(FamilyInet, tbl); t != nil {
			existingSet = t.FindSet(setName)
		}
		if timeout != "" || (existingSet != nil && existingSet.HasFlag("timeout")) {
			flags = append(flags, "timeout")
		}

		setSpec := fmt.Sprintf("add set inet %s %s { type %s; flags %s; }", tbl, setName, keyType, strings.Join(flags, ", "))
		cmds = append(cmds,
			fmt.Sprintf("add table inet %s", tbl),
			setSpec,
			fmt.Sprintf("add chain inet %s input { type filter hook input priority 0; }", tbl),
		)

		// Format elements with optional timeout
		rawParts := strings.Split(ips, ",")
		elems := make([]SetElement, 0, len(rawParts))
		for _, p := range rawParts {
			p = strings.TrimSpace(p)
			if p != "" {
				elems = append(elems, SetElement{Value: p, Timeout: timeout})
			}
		}
		cmds = append(cmds, fmt.Sprintf("add element inet %s %s %s", tbl, setName, RenderElementsLiteral(elems)))

		// Add top drop rule if chain doesn't already reference @setName
		hasRef := false
		if t := rs.FindTable(FamilyInet, tbl); t != nil {
			if c := t.FindChain("input"); c != nil {
				for _, r := range c.Rules {
					if strings.Contains(r.SrcAddr, "@"+setName) || strings.Contains(r.RawExpr, "@"+setName) {
						hasRef = true
						break
					}
				}
			}
		}
		if !hasRef {
			cmds = append(cmds, fmt.Sprintf("insert rule inet %s input %s saddr @%s counter drop comment %q", tbl, af, setName, "Drop blacklisted IPs"))
		}
		sumCN = fmt.Sprintf("封禁 IP/网段 %s (集合 @%s)", ips, setName)
		sumEN = fmt.Sprintf("Ban IP/CIDR %s in @%s", ips, setName)

	case WizardAllowIP:
		ips := get("ips", "")
		if ips == "" {
			return StagedOp{}, fmt.Errorf("请填写信任白名单 IP 或网段")
		}
		if err := ValidateAddrExpr(ips); err != nil {
			return StagedOp{}, err
		}
		ports := strings.TrimSpace(vals["ports"])
		if err := ValidatePortExpr(ports); err != nil {
			return StagedOp{}, err
		}
		comment := get("comment", "Trusted whitelist")
		proto := ""
		if ports != "" {
			proto = "tcp"
		}
		cmds = append(cmds,
			"add table inet filter",
			"add chain inet filter input { type filter hook input priority 0; }",
		)
		r := &Rule{
			Family:     FamilyInet,
			Table:      "filter",
			Chain:      "input",
			SrcAddr:    ips,
			Protocol:   proto,
			DstPorts:   ports,
			HasCounter: true,
			Verdict:    VerdictAccept,
			Comment:    comment,
		}
		cmds = append(cmds, r.RenderAddCommand("insert", 0, nil))
		sumCN = fmt.Sprintf("加白信任地址 %s (置顶放行)", ips)
		sumEN = fmt.Sprintf("Whitelist %s at top of input", ips)

	case WizardPortForward:
		listenPort := get("listen_port", "")
		if err := ValidatePortExpr(listenPort); err != nil || listenPort == "" {
			return StagedOp{}, fmt.Errorf("本机监听端口无效")
		}
		target := get("target", "")
		if !strings.Contains(target, ":") {
			return StagedOp{}, fmt.Errorf("转发目标需为 IP:端口 格式，例如 192.168.1.50:80")
		}
		hostPart, portPart, _ := strings.Cut(target, ":")
		if err := ValidateAddrExpr(hostPart); err != nil {
			return StagedOp{}, fmt.Errorf("转发目标 IP 无效: %w", err)
		}
		if err := ValidatePortExpr(portPart); err != nil {
			return StagedOp{}, fmt.Errorf("转发目标端口无效: %w", err)
		}
		proto := get("proto", "tcp")
		inIface := strings.TrimSpace(vals["in_iface"])
		masq := get("masq", "yes") == "yes"

		cmds = append(cmds,
			"add table ip nat",
			"add chain ip nat prerouting { type nat hook prerouting priority -100; }",
			"add chain ip nat postrouting { type nat hook postrouting priority 100; }",
			"add table inet filter",
			"add chain inet filter forward { type filter hook forward priority 0; }",
		)
		dnatRule := &Rule{
			Family:     FamilyIP,
			Table:      "nat",
			Chain:      "prerouting",
			InIfaces:   inIface,
			Protocol:   proto,
			DstPorts:   listenPort,
			HasCounter: true,
			Verdict:    VerdictDNAT,
			NATTarget:  target,
			Comment:    fmt.Sprintf("Forward :%s -> %s", listenPort, target),
		}
		cmds = append(cmds, dnatRule.RenderAddCommand("add", 0, nil))

		fwdIn := &Rule{
			Family:     FamilyInet,
			Table:      "filter",
			Chain:      "forward",
			DstAddr:    hostPart,
			Protocol:   proto,
			DstPorts:   portPart,
			HasCounter: true,
			Verdict:    VerdictAccept,
			Comment:    fmt.Sprintf("Allow forwarded traffic to %s", target),
		}
		fwdBack := &Rule{
			Family:   FamilyInet,
			Table:    "filter",
			Chain:    "forward",
			CTStates: []string{"established", "related"},
			Verdict:  VerdictAccept,
			Comment:  "Allow return forwarded traffic",
		}
		cmds = append(cmds,
			fwdBack.RenderAddCommand("insert", 0, nil),
			fwdIn.RenderAddCommand("add", 0, nil),
		)
		if masq {
			masqRule := &Rule{
				Family:     FamilyIP,
				Table:      "nat",
				Chain:      "postrouting",
				DstAddr:    hostPart,
				Protocol:   proto,
				DstPorts:   portPart,
				HasCounter: true,
				Verdict:    VerdictMasquerade,
				Comment:    fmt.Sprintf("Hairpin/SNAT for DNAT %s", target),
			}
			cmds = append(cmds, masqRule.RenderAddCommand("add", 0, nil))
		}
		warn = "提示: Linux 端口转发还需确保内核开启 sysctl net.ipv4.ip_forward=1"
		sumCN = fmt.Sprintf("端口转发 :%s (%s) -> %s", listenPort, strings.ToUpper(proto), target)
		sumEN = fmt.Sprintf("Port forward :%s (%s) -> %s", listenPort, strings.ToUpper(proto), target)

	case WizardSSHRateGuard:
		port := get("port", "22")
		if err := ValidatePortExpr(port); err != nil {
			return StagedOp{}, err
		}
		rate := get("rate", "6/minute burst 10 packets")
		meterSet := "rate_guard_" + strings.ReplaceAll(port, ",", "_")
		cmds = append(cmds,
			"add table inet filter",
			fmt.Sprintf("add set inet filter %s { type ipv4_addr; size 65535; flags dynamic, timeout; timeout 10m; }", meterSet),
			"add chain inet filter input { type filter hook input priority 0; }",
			fmt.Sprintf("insert rule inet filter input tcp dport %s ct state new counter drop comment %q", port, "Drop excess brute-force on port "+port),
			fmt.Sprintf("insert rule inet filter input tcp dport %s ct state new add @%s { ip saddr limit rate %s } counter accept comment %q", port, meterSet, rate, "Rate-guarded accept on port "+port),
			"insert rule inet filter input ct state { established, related } accept",
		)
		sumCN = fmt.Sprintf("启用端口 %s 单IP防爆破限速 (%s)", port, rate)
		sumEN = fmt.Sprintf("Enable per-IP brute-force guard on port %s (%s)", port, rate)

	case WizardNATGateway:
		wan := get("wan_iface", "eth0")
		lan := get("lan_cidr", "10.8.0.0/24")
		if err := ValidateAddrExpr(lan); err != nil {
			return StagedOp{}, err
		}
		cmds = append(cmds,
			"add table ip nat",
			"add chain ip nat postrouting { type nat hook postrouting priority 100; }",
			fmt.Sprintf("add rule ip nat postrouting oifname %q ip saddr %s counter masquerade comment %q", wan, lan, "NAT masquerade for "+lan),
			"add table inet filter",
			"add chain inet filter forward { type filter hook forward priority 0; }",
			"insert rule inet filter forward ct state { established, related } accept",
			fmt.Sprintf("add rule inet filter forward ip saddr %s oifname %q counter accept comment %q", lan, wan, "Allow LAN/VPN outbound forward"),
		)
		warn = "提示: 网关转发需确保内核 sysctl net.ipv4.ip_forward=1"
		sumCN = fmt.Sprintf("配置网段 %s 经 %s 共享上网 (NAT Masquerade)", lan, wan)
		sumEN = fmt.Sprintf("Configure NAT masquerade for %s via %s", lan, wan)

	case WizardTplWebServer:
		sshPort := get("ssh_port", "22")
		webPorts := get("web_ports", "80, 443")
		tbl := get("table", "filter")
		if err := ValidatePortExpr(sshPort); err != nil {
			return StagedOp{}, err
		}
		if err := ValidatePortExpr(webPorts); err != nil {
			return StagedOp{}, err
		}
		if err := ValidateIdentifier(tbl); err != nil {
			return StagedOp{}, err
		}
		_, fmtWeb := NormalizeListExpr(webPorts)
		cmds = []string{
			fmt.Sprintf("add table inet %s", tbl),
			fmt.Sprintf("flush table inet %s", tbl),
			fmt.Sprintf("add set inet %s ssh_meter { type ipv4_addr; size 65535; flags dynamic, timeout; timeout 5m; }", tbl),
			fmt.Sprintf("add chain inet %s input { type filter hook input priority 0; policy drop; }", tbl),
			fmt.Sprintf("add chain inet %s forward { type filter hook forward priority 0; policy drop; }", tbl),
			fmt.Sprintf("add chain inet %s output { type filter hook output priority 0; policy accept; }", tbl),
			fmt.Sprintf("add rule inet %s input iifname \"lo\" accept comment \"Allow loopback\"", tbl),
			fmt.Sprintf("add rule inet %s input ct state { established, related } accept comment \"Allow established/related\"", tbl),
			fmt.Sprintf("add rule inet %s input ct state invalid drop comment \"Drop invalid packets\"", tbl),
			fmt.Sprintf("add rule inet %s input icmp type echo-request limit rate 10/second accept comment \"Allow IPv4 ping\"", tbl),
			fmt.Sprintf("add rule inet %s input icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment \"Allow safe ICMPv6 & NDP\"", tbl),
			fmt.Sprintf("add rule inet %s input tcp dport %s ct state new add @ssh_meter { ip saddr limit rate 10/minute burst 15 packets } counter accept comment \"Allow SSH (rate-guarded)\"", tbl, sshPort),
			fmt.Sprintf("add rule inet %s input tcp dport %s ct state new counter accept comment \"Allow Web HTTP/HTTPS\"", tbl, fmtWeb),
		}
		warn = fmt.Sprintf("安全确认: 入站默认策略将设为 DROP，请确认您的当前 SSH 端口确实为 %s！", sshPort)
		sumCN = fmt.Sprintf("应用 Web 服务器安全基线模板 (SSH:%s, Web:%s, 默认DROP)", sshPort, webPorts)
		sumEN = fmt.Sprintf("Apply Web Server Baseline (SSH:%s, Web:%s, policy DROP)", sshPort, webPorts)

	case WizardTplDockerSafe:
		sshPort := get("ssh_port", "22")
		extraPorts := get("extra_ports", "80, 443")
		dockerIface := get("docker_iface", "docker0")
		if err := ValidatePortExpr(sshPort); err != nil {
			return StagedOp{}, err
		}
		if err := ValidatePortExpr(extraPorts); err != nil {
			return StagedOp{}, err
		}
		_, fmtExtra := NormalizeListExpr(extraPorts)
		cmds = []string{
			"add table inet host_guard",
			"flush table inet host_guard",
			"add chain inet host_guard input { type filter hook input priority 0; policy drop; }",
			"add rule inet host_guard input iifname \"lo\" accept comment \"Allow loopback\"",
			fmt.Sprintf("add rule inet host_guard input iifname %q accept comment \"Trust local Docker bridge\"", dockerIface),
			"add rule inet host_guard input ct state { established, related } accept comment \"Allow established\"",
			"add rule inet host_guard input ct state invalid drop comment \"Drop invalid\"",
			"add rule inet host_guard input meta l4proto { icmp, ipv6-icmp } accept comment \"Allow ICMP/ICMPv6\"",
			fmt.Sprintf("add rule inet host_guard input tcp dport %s counter accept comment \"Allow Host SSH\"", sshPort),
		}
		if fmtExtra != "" {
			cmds = append(cmds, fmt.Sprintf("add rule inet host_guard input tcp dport %s counter accept comment \"Allow Host Public Ports\"", fmtExtra))
		}
		warn = fmt.Sprintf("Docker 兼容模式: 仅创建/刷新独立表 inet host_guard，不会清空 Docker 自身的 nat/filter 表 (请确认 SSH 端口为 %s)", sshPort)
		sumCN = fmt.Sprintf("应用 Docker 宿主机兼容防火墙 (独立表 host_guard, SSH:%s)", sshPort)
		sumEN = fmt.Sprintf("Apply Docker-Safe Host Firewall (table inet host_guard, SSH:%s)", sshPort)

	case WizardTplWireGuard:
		wgPort := get("wg_port", "51820")
		wgIface := get("wg_iface", "wg0")
		wanIface := get("wan_iface", "eth0")
		sshPort := get("ssh_port", "22")
		if err := ValidatePortExpr(wgPort); err != nil {
			return StagedOp{}, err
		}
		if err := ValidatePortExpr(sshPort); err != nil {
			return StagedOp{}, err
		}
		cmds = []string{
			"add table inet wg_firewall",
			"flush table inet wg_firewall",
			"add chain inet wg_firewall input { type filter hook input priority 0; policy drop; }",
			"add chain inet wg_firewall forward { type filter hook forward priority 0; policy drop; }",
			"add rule inet wg_firewall input iifname \"lo\" accept",
			"add rule inet wg_firewall input ct state { established, related } accept",
			"add rule inet wg_firewall input meta l4proto { icmp, ipv6-icmp } accept",
			fmt.Sprintf("add rule inet wg_firewall input tcp dport %s counter accept comment \"Allow SSH\"", sshPort),
			fmt.Sprintf("add rule inet wg_firewall input udp dport %s counter accept comment \"Allow WireGuard UDP\"", wgPort),
			fmt.Sprintf("add rule inet wg_firewall input iifname %q accept comment \"Allow VPN peers to gateway\"", wgIface),
			"add rule inet wg_firewall forward ct state { established, related } accept",
			fmt.Sprintf("add rule inet wg_firewall forward iifname %q counter accept comment \"Allow WireGuard outbound\"", wgIface),
			"add table ip wg_nat",
			"flush table ip wg_nat",
			"add chain ip wg_nat postrouting { type nat hook postrouting priority 100; }",
			fmt.Sprintf("add rule ip wg_nat postrouting oifname %q counter masquerade comment \"WireGuard WAN NAT\"", wanIface),
		}
		warn = "提示: WireGuard 网关需开启内核转发 sysctl net.ipv4.ip_forward=1"
		sumCN = fmt.Sprintf("应用 WireGuard VPN 网关模板 (UDP:%s, %s -> %s)", wgPort, wgIface, wanIface)
		sumEN = fmt.Sprintf("Apply WireGuard VPN Server Template (UDP:%s, %s -> %s)", wgPort, wgIface, wanIface)

	case WizardTplWorkstation:
		allowPing := get("allow_lan_ping", "yes") == "yes"
		cmds = []string{
			"add table inet workstation",
			"flush table inet workstation",
			"add chain inet workstation input { type filter hook input priority 0; policy drop; }",
			"add chain inet workstation forward { type filter hook forward priority 0; policy drop; }",
			"add chain inet workstation output { type filter hook output priority 0; policy accept; }",
			"add rule inet workstation input iifname \"lo\" accept comment \"Allow loopback\"",
			"add rule inet workstation input ct state { established, related } accept comment \"Allow return traffic\"",
			"add rule inet workstation input ct state invalid drop comment \"Drop invalid\"",
			"add rule inet workstation input icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment \"Allow IPv6 NDP\"",
		}
		if allowPing {
			cmds = append(cmds, "add rule inet workstation input icmp type echo-request limit rate 5/second accept comment \"Allow rate-limited ping\"")
		}
		sumCN = "应用工作站隐身防护模板 (出站自由, 入站默认静默丢弃)"
		sumEN = "Apply Stealth Workstation Firewall Template"

	default:
		return StagedOp{}, fmt.Errorf("未知向导类型: %s", id)
	}

	return StagedOp{
		Kind:        OpBatchScript,
		SummaryCN:   sumCN,
		SummaryEN:   sumEN,
		Commands:    cmds,
		RiskWarning: warn,
	}, nil
}

// NewDemoRuleset builds a rich, realistic initial sandbox ruleset so users on macOS/Windows/Linux
// can immediately explore tables, chains, sets, counters, NAT, and syntax translations out of the box.
func NewDemoRuleset() *Ruleset {
	return &Ruleset{
		Version: "1.1.1 (sandbox)",
		Tables: []*Table{
			{
				Family: FamilyInet,
				Name:   "filter",
				Handle: 1,
				Sets: []*Set{
					{
						Family:  FamilyInet,
						Table:   "filter",
						Name:    "blacklist_v4",
						Handle:  10,
						KeyType: "ipv4_addr",
						Flags:   []string{"interval", "timeout"},
						Timeout: "24h",
						Elements: []SetElement{
							{Value: "198.51.100.23", Timeout: "24h", Expires: "21h14m", Comment: "SSH brute-force scanner"},
							{Value: "203.0.113.0/24", Timeout: "7d", Expires: "6d18h", Comment: "Malicious botnet subnet"},
						},
					},
					{
						Family:  FamilyInet,
						Table:   "filter",
						Name:    "admin_ips",
						Handle:  11,
						KeyType: "ipv4_addr",
						Flags:   []string{"interval"},
						Elements: []SetElement{
							{Value: "10.0.0.0/8", Comment: "Corporate VPN"},
							{Value: "192.168.1.0/24", Comment: "Office LAN"},
						},
					},
				},
				Chains: []*Chain{
					{
						Family:   FamilyInet,
						Table:    "filter",
						Name:     "input",
						Handle:   2,
						Type:     ChainTypeFilter,
						Hook:     HookInput,
						Priority: 0,
						Policy:   PolicyDrop,
						Rules: []*Rule{
							{
								Family: FamilyInet, Table: "filter", Chain: "input", Handle: 21,
								InIfaces: "lo", Verdict: VerdictAccept, Comment: "Allow local loopback",
								HasCounter: true, Counter: &PacketCounter{Packets: 14820, Bytes: 3_421_184},
							},
							{
								Family: FamilyInet, Table: "filter", Chain: "input", Handle: 22,
								CTStates: []string{"established", "related"}, Verdict: VerdictAccept, Comment: "Allow established connections",
								HasCounter: true, Counter: &PacketCounter{Packets: 894_310, Bytes: 1_284_902_400},
							},
							{
								Family: FamilyInet, Table: "filter", Chain: "input", Handle: 23,
								CTStates: []string{"invalid"}, Verdict: VerdictDrop, Comment: "Drop malformed/invalid packets",
								HasCounter: true, Counter: &PacketCounter{Packets: 312, Bytes: 18_720},
							},
							{
								Family: FamilyInet, Table: "filter", Chain: "input", Handle: 24,
								SrcAddr: "@blacklist_v4", Verdict: VerdictDrop, Comment: "Block dynamic IP blacklist",
								HasCounter: true, Counter: &PacketCounter{Packets: 4_519, Bytes: 271_140},
							},
							{
								Family: FamilyInet, Table: "filter", Chain: "input", Handle: 25,
								SrcAddr: "@admin_ips", Protocol: "tcp", DstPorts: "22", CTStates: []string{"new"},
								Verdict: VerdictAccept, Comment: "Allow SSH from trusted admin networks",
								HasCounter: true, Counter: &PacketCounter{Packets: 186, Bytes: 11_904},
							},
							{
								Family: FamilyInet, Table: "filter", Chain: "input", Handle: 26,
								Protocol: "tcp", DstPorts: "80, 443", CTStates: []string{"new"},
								Verdict: VerdictAccept, Comment: "Allow public HTTP & HTTPS",
								HasCounter: true, Counter: &PacketCounter{Packets: 62_450, Bytes: 3_996_800},
							},
							{
								Family: FamilyInet, Table: "filter", Chain: "input", Handle: 27,
								Protocol: "icmp", ICMPType: "echo-request", RateLimit: "10/second",
								Verdict: VerdictAccept, Comment: "Rate-limited ICMP ping",
								HasCounter: true, Counter: &PacketCounter{Packets: 945, Bytes: 79_380},
							},
						},
					},
					{
						Family:   FamilyInet,
						Table:    "filter",
						Name:     "forward",
						Handle:   3,
						Type:     ChainTypeFilter,
						Hook:     HookForward,
						Priority: 0,
						Policy:   PolicyDrop,
						Rules: []*Rule{
							{
								Family: FamilyInet, Table: "filter", Chain: "forward", Handle: 31,
								CTStates: []string{"established", "related"}, Verdict: VerdictAccept,
								Comment: "Allow return forwarded traffic", HasCounter: true, Counter: &PacketCounter{Packets: 25_100, Bytes: 19_450_000},
							},
							{
								Family: FamilyInet, Table: "filter", Chain: "forward", Handle: 32,
								DstAddr: "192.168.10.20", Protocol: "tcp", DstPorts: "8080",
								Verdict: VerdictAccept, Comment: "Allow DNAT traffic to internal app",
								HasCounter: true, Counter: &PacketCounter{Packets: 1_240, Bytes: 98_400},
							},
						},
					},
					{
						Family:   FamilyInet,
						Table:    "filter",
						Name:     "output",
						Handle:   4,
						Type:     ChainTypeFilter,
						Hook:     HookOutput,
						Priority: 0,
						Policy:   PolicyAccept,
						Rules:    []*Rule{},
					},
				},
			},
			{
				Family: FamilyIP,
				Name:   "nat",
				Handle: 5,
				Chains: []*Chain{
					{
						Family:   FamilyIP,
						Table:    "nat",
						Name:     "prerouting",
						Handle:   51,
						Type:     ChainTypeNAT,
						Hook:     HookPrerouting,
						Priority: -100,
						Rules: []*Rule{
							{
								Family: FamilyIP, Table: "nat", Chain: "prerouting", Handle: 52,
								InIfaces: "eth0", Protocol: "tcp", DstPorts: "8443",
								Verdict: VerdictDNAT, NATTarget: "192.168.10.20:8080",
								Comment: "Port forward :8443 -> internal service",
								HasCounter: true, Counter: &PacketCounter{Packets: 1_240, Bytes: 74_400},
							},
						},
					},
					{
						Family:   FamilyIP,
						Table:    "nat",
						Name:     "postrouting",
						Handle:   53,
						Type:     ChainTypeNAT,
						Hook:     HookPostrouting,
						Priority: 100,
						Rules: []*Rule{
							{
								Family: FamilyIP, Table: "nat", Chain: "postrouting", Handle: 54,
								OutIfaces: "eth0", SrcAddr: "10.8.0.0/24",
								Verdict: VerdictMasquerade, Comment: "WireGuard VPN outbound NAT",
								HasCounter: true, Counter: &PacketCounter{Packets: 42_810, Bytes: 54_120_900},
							},
						},
					},
				},
			},
		},
	}
}
