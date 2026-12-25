package ui

// T selects Chinese ("cn") or English ("en") copy.
func T(lang, cn, en string) string {
	if lang == "en" {
		return en
	}
	return cn
}

// CheatEntry represents one entry in the interactive nftables & iptables->nft cheat sheet.
type CheatEntry struct {
	CategoryCN string
	CategoryEN string
	TitleCN    string
	TitleEN    string
	LegacyCmd  string // Equivalent iptables / ufw command
	NFTCmd     string // Exact shell-ready nft command
	NoteCN     string
	NoteEN     string
}

func AllCheatSheetEntries() []CheatEntry {
	return []CheatEntry{
		{
			CategoryCN: "查看与诊断", CategoryEN: "Inspect & Debug",
			TitleCN:    "查看全部规则并显示 Handle 编号 (删除/修改必备)",
			TitleEN:    "List full ruleset with rule handles",
			LegacyCmd:  "iptables -L -n -v --line-numbers",
			NFTCmd:     "sudo nft -a list ruleset",
			NoteCN:     "-a 参数会显示 `# handle 数字`，nft 删除或定点插入规则全靠这个编号",
			NoteEN:     "-a reveals `# handle N`, required for deleting or inserting before a specific rule",
		},
		{
			CategoryCN: "查看与诊断", CategoryEN: "Inspect & Debug",
			TitleCN:    "仅测试语法合法性而不真正生效 (Dry-Run)",
			TitleEN:    "Dry-run check syntax without applying",
			LegacyCmd:  "iptables-restore --test < rules.v4",
			NFTCmd:     "sudo nft -c -f /etc/nftables.conf",
			NoteCN:     "-c (--check) 会将脚本送入内核做完整预检，报错精确到行号，绝对安全",
			NoteEN:     "-c validates against kernel netlink without mutating active firewall state",
		},
		{
			CategoryCN: "表与链管理", CategoryEN: "Tables & Chains",
			TitleCN:    "创建 IPv4+IPv6 双栈过滤表与入站挂载链",
			TitleEN:    "Create dual-stack inet table & input base chain",
			LegacyCmd:  "iptables + ip6tables INPUT chain",
			NFTCmd:     "sudo nft 'add table inet filter; add chain inet filter input { type filter hook input priority 0; policy accept; }'",
			NoteCN:     "inet 簇同时管辖 IPv4 与 IPv6！注意花括号结尾前必须有分号 `; }` 且外层加单引号防 Shell 解析",
			NoteEN:     "inet covers both IPv4 & IPv6. Note the mandatory trailing semicolon `; }` inside single quotes",
		},
		{
			CategoryCN: "表与链管理", CategoryEN: "Tables & Chains",
			TitleCN:    "切换入站链默认策略为 DROP (白名单模式)",
			TitleEN:    "Change base chain default policy to DROP",
			LegacyCmd:  "iptables -P INPUT DROP",
			NFTCmd:     "sudo nft 'add chain inet filter input { policy drop; }'",
			NoteCN:     "切为 drop 前务必确保已放行当前 SSH 端口及 ct state { established, related }！",
			NoteEN:     "Always allow SSH and `ct state { established, related }` before switching policy to drop!",
		},
		{
			CategoryCN: "端口与协议", CategoryEN: "Ports & Protocols",
			TitleCN:    "一条规则同时开放多个 TCP 端口 (80, 443, 8000-8010)",
			TitleEN:    "Allow multiple TCP ports and ranges in a single rule",
			LegacyCmd:  "iptables -A INPUT -p tcp -m multiport --dports 80,443,8000:8010 -j ACCEPT",
			NFTCmd:     "sudo nft 'add rule inet filter input tcp dport { 80, 443, 8000-8010 } counter accept'",
			NoteCN:     "nft 原生支持匿名集合 `{ a, b, c-d }`，比 iptables multiport 快且简洁",
			NoteEN:     "Anonymous set `{ 80, 443, 8000-8010 }` matches all ports in O(1)/tree lookup",
		},
		{
			CategoryCN: "端口与协议", CategoryEN: "Ports & Protocols",
			TitleCN:    "一条规则同时匹配 TCP 和 UDP 同一个端口 (如 DNS 53)",
			TitleEN:    "Match BOTH TCP and UDP port in one rule (`th dport`)",
			LegacyCmd:  "需写两条 iptables (-p tcp ... 与 -p udp ...)",
			NFTCmd:     "sudo nft 'add rule inet filter input meta l4proto { tcp, udp } th dport 53 counter accept'",
			NoteCN:     "`th` (Transport Header) 可同时读取 TCP/UDP 头部的端口字段，告别重复写两条规则！",
			NoteEN:     "`th dport` inspects the transport-layer port across both TCP and UDP simultaneously",
		},
		{
			CategoryCN: "连接状态与基础", CategoryEN: "Stateful Filtering",
			TitleCN:    "放行已建立/关联回包流量并丢弃畸形包",
			TitleEN:    "Accept established/related and drop invalid packets",
			LegacyCmd:  "iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
			NFTCmd:     "sudo nft 'insert rule inet filter input ct state { established, related } accept'",
			NoteCN:     "防火墙入站链第一优先级必备规则，保证所有已握手连接与本机出站回包畅通",
			NoteEN:     "Essential top rule in stateful firewalls so active sessions and outbound replies flow freely",
		},
		{
			CategoryCN: "IP 集合与封禁", CategoryEN: "Sets & IP Banning",
			TitleCN:    "创建支持网段(CIDR)与自动解封倒计时的动态黑名单集合",
			TitleEN:    "Create interval IP blacklist set with auto-expiry timeout",
			LegacyCmd:  "ipset create blacklist hash:net timeout 86400",
			NFTCmd:     "sudo nft 'add set inet filter blacklist { type ipv4_addr; flags interval, timeout; timeout 24h; }'",
			NoteCN:     "无需额外安装 ipset！nft 原生内置高性能集合，直接通过 `@blacklist` 引用",
			NoteEN:     "Replaces ipset natively! Reference in rules via `ip saddr @blacklist drop`",
		},
		{
			CategoryCN: "IP 集合与封禁", CategoryEN: "Sets & IP Banning",
			TitleCN:    "向黑名单集合动态封禁 IP 并指定 2 小时后自动解封",
			TitleEN:    "Add IP/CIDR to set with custom 2h expiration",
			LegacyCmd:  "ipset add blacklist 198.51.100.7 timeout 7200",
			NFTCmd:     "sudo nft 'add element inet filter blacklist { 198.51.100.7 timeout 2h, 203.0.113.0/24 }'",
			NoteCN:     "无需改动规则本身，O(1) 动态增删千万级 IP，到期内核自动清理",
			NoteEN:     "Zero rule reload needed; kernel automatically evicts expired elements",
		},
		{
			CategoryCN: "NAT 与端口转发", CategoryEN: "NAT & Port Forwarding",
			TitleCN:    "端口转发 (本机 8080 转发至内网 192.168.1.50:80)",
			TitleEN:    "DNAT Port Forwarding (:8080 -> 192.168.1.50:80)",
			LegacyCmd:  "iptables -t nat -A PREROUTING -p tcp --dport 8080 -j DNAT --to-destination 192.168.1.50:80",
			NFTCmd:     "sudo nft 'add rule ip nat prerouting tcp dport 8080 counter dnat to 192.168.1.50:80'",
			NoteCN:     "注意：还需确保 forward 链放行目标流量，且开启内核 sysctl net.ipv4.ip_forward=1（建议直接用本工具 Tab 2 向导一键生成三件套）",
			NoteEN:     "Also allow in `forward` chain and enable `net.ipv4.ip_forward=1` (use Tab 2 Port Forward Wizard!)",
		},
		{
			CategoryCN: "NAT 与端口转发", CategoryEN: "NAT & Port Forwarding",
			TitleCN:    "出口共享上网伪装 (NAT Masquerade)",
			TitleEN:    "Outbound WAN Masquerade (SNAT for dynamic WAN IP)",
			LegacyCmd:  "iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE",
			NFTCmd:     "sudo nft 'add rule ip nat postrouting oifname \"eth0\" ip saddr 10.8.0.0/24 counter masquerade'",
			NoteCN:     "`oifname` 按网卡名字动态匹配（支持虚拟网卡重启如 wg0/ppp0），优于静态索引 `oif`",
			NoteEN:     "`oifname` matches interface name dynamically even if virtual interfaces recreate",
		},
		{
			CategoryCN: "限速与防爆破", CategoryEN: "Rate Limiting",
			TitleCN:    "单源 IP 动态防爆破限速 (SSH 每分钟最多 6 次新连接)",
			TitleEN:    "Per-source-IP SSH brute-force rate limit",
			LegacyCmd:  "iptables -m recent --name SSH --update --seconds 60 --hitcount 6 -j DROP",
			NFTCmd:     "sudo nft 'add rule inet filter input tcp dport 22 ct state new add @ssh_meter { ip saddr limit rate 6/minute burst 10 packets } accept'",
			NoteCN:     "需先创建带 `flags dynamic, timeout;` 的集合 `@ssh_meter`（可在 Tab 2 一键生成）",
			NoteEN:     "Pairs with a `flags dynamic, timeout;` set `@ssh_meter` (1-click in Tab 2 SSH Guard Wizard)",
		},
		{
			CategoryCN: "规则增删改顺序", CategoryEN: "Edit & Delete Rules",
			TitleCN:    "在指定 Handle 规则之前精准插入新规则",
			TitleEN:    "Insert a rule right before an existing handle",
			LegacyCmd:  "iptables -I INPUT 3 ...",
			NFTCmd:     "sudo nft 'insert rule inet filter input position 25 tcp dport 8443 accept'",
			NoteCN:     "`insert ... position 25` 插在 handle 25 之前；`add ... position 25` 插在 handle 25 之后",
			NoteEN:     "`insert ... position N` places before handle N; `add ... position N` places after handle N",
		},
		{
			CategoryCN: "规则增删改顺序", CategoryEN: "Edit & Delete Rules",
			TitleCN:    "按 Handle 删除单条规则 / 持久化保存全量规则",
			TitleEN:    "Delete rule by handle / Save ruleset persistently",
			LegacyCmd:  "iptables -D INPUT 3  /  iptables-save > /etc/iptables/rules.v4",
			NFTCmd:     "sudo nft delete rule inet filter input handle 25   # 保存: sudo sh -c 'nft list ruleset > /etc/nftables.conf'",
			NoteCN:     "在 Linux 上保存至 `/etc/nftables.conf` 并执行 `systemctl enable nftables` 即可开机自启",
			NoteEN:     "Save to `/etc/nftables.conf` and enable `systemctl enable nftables` for boot persistence",
		},
	}
}

// HookFlowDiagram returns a concise visual reference of Netfilter packet flow & standard hook priorities.
func HookFlowDiagram(lang string) string {
	if lang == "en" {
		return `Packet Flow:  [NIC Ingress] ──▶ [prerouting (-100 dstnat)] ──┬──▶ (For local host) ──▶ [input (0 filter)] ──▶ Local Process
                                                              └──▶ (Routed/Forwarded) ──▶ [forward (0 filter)] ──┐
              Local Process ──▶ [output (-100 nat / 0 filter)] ──────────────────────────────────────────────────┴──▶ [postrouting (100 srcnat)] ──▶ [NIC]
Priorities:   raw = -300  |  mangle = -150  |  dstnat = -100  |  filter = 0  |  security = 50  |  srcnat = 100  (smaller runs earlier)`
	}
	return `数据包流向:  [网卡入口] ──▶ [prerouting (-100 目的NAT)] ──┬──▶ (发往本机) ──▶ [input (0 入站过滤)] ──▶ 本机进程
                                                           └──▶ (跨网卡转发) ─▶ [forward (0 转发过滤)] ──┐
             本机进程发包 ─▶ [output (-100 本机NAT / 0 出站过滤)] ───────────────────────────────────────┴──▶ [postrouting (100 源NAT伪装)] ──▶ [网卡发出]
标准优先级:  raw = -300  |  mangle = -150  |  dstnat = -100  |  filter = 0  |  security = 50  |  srcnat = 100  (数值越小越先执行)`
}
