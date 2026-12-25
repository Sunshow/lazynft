# 🛡️ lazynft — 告别死记硬背 `nft` 语法的跨平台可视化 TUI

`lazynft` 是一个单文件、零依赖、跨平台（**Linux / macOS / Windows**）的 `nftables` 终端交互界面（TUI）管理与语法编排工具。

针对 `nft` 命令**花括号分号难记、Hook 与优先级难记、Handle 句柄增删繁琐、TCP+UDP 双协议与端口转发三件套极易写错、误配 DROP 锁死 SSH** 等痛点设计，让你无需记忆任何 `nft` 语法即可安全管理防火墙或生成标准命令与脚本。

---

## ✨ 核心特性

1. **🔍 语法透视镜（Syntax Lens）**：光标移到任何表、链、集合或规则上，底部实时展示**大白话中文/英文语义解释** + **已妥善处理 Shell 单引号转义的 `sudo nft '...'` 等价命令**（按 `y` 一键复制，支持本机剪贴板与 SSH 终端 OSC52 剪贴板）。
2. **✨ 零语法可视化规则构建器（按 `a` / `i` / `e`）**：
   - 点选协议（支持 `TCP+UDP` 自动展开为 `meta l4proto { tcp, udp } th dport ...`）、端口列表/区间、源/目标 IP 或 `@集合`、网卡、连接状态（`ct state`）、流量统计与限速、动作（`ACCEPT` / `DROP` / `REJECT` / `DNAT` / `MASQUERADE` / `JUMP`）。
   - 底部**实时动态预览**生成的 `nft` 命令并在提交前校验 IP/端口/DNAT 合法性。
   - 自动解决 `inet` 双栈表下 `dnat ip to ...`、花括号结尾 `; }` 等最常见 `nft` 报错。
3. **⚡ 10 大高频场景向导与安全基线模板（按 `2`）**：
   - **一键开放服务端口**、**动态 IP/网段黑名单 `@blacklist`（支持 `24h` 自动解封倒计时）**、**管理 IP 置顶加白**
   - **端口转发（DNAT 三件套）**：一次自动配齐 `prerouting DNAT` + `forward 状态放行` + `postrouting Masquerade`
   - **SSH 单源 IP 动态防爆破限速**、**软路由 / VPN 出口共享上网（NAT Masquerade）**
   - **Web 服务器基线**、**Docker 宿主机无损兼容防火墙（独立表 `inet host_guard`，绝不 `flush ruleset` 破坏容器网络！）**、**WireGuard VPN 全套模板**、**个人工作站隐身模板**。
4. **🛡️ Git 式待提交事务队列 + 内核预检 + 30 秒防失联自动回滚（按 `3`）**：
   - 所有增删改先进入待提交队列并在左侧树实时预览（标注 `★待交`），支持 `u` 随时撤销。
   - 按 `c` 调用 `nft -c -f -` 进行内核级 Dry-Run 语法预检；按 `S` 通过单次 Netlink 原子事务（`nft -f -`）一次性生效。
   - 支持**防失联 30 秒自动回滚保护（Deadman Rollback）**：在远程 SSH 或本机修改高危规则后若失联未确认，后台守护计时器自动恢复修改前快照！
5. **🌍 真正的跨平台三栖架构（按 `C` 随时热切换）**：
   - **🟢 Linux 本机直连模式**：自动检测 `/usr/sbin/nft` 与 `sudo`，直接读写本机内核（兼容 JSON `nft -j` 与纯文本回退解析）。
   - **🟣 macOS / Windows / Linux 远程 SSH 模式**：坐在 Mac 或 Windows 电脑上通过系统 OpenSSH（自动复用 `~/.ssh/config` 与 SSH Agent）直接可视化管理远程 Linux 服务器防火墙！
   - **🟡 跨平台离线沙盒与编排器模式**：无需 Linux 或 root 权限即可可视化编排、模拟执行、导入现有 `.nft` / JSON 文件审计，并一键导出标准 `/etc/nftables.conf`。
6. **📖 内置全量脚本预览与 `iptables → nft` 对照速查手册（按 `4`）**：包含数据包 Netfilter 钩子流向图、优先级速查与 14 类高频 `iptables/ipset` 转 `nft` 对照命令。

---

## 🚀 快速启动与安装

### 方式一：Debian / Ubuntu `.deb` 包或 Linux 静态单文件安装（零依赖）

前往 [GitHub Releases](https://github.com/Sunshow/lazynft/releases/latest) 下载对应架构（`amd64`、`amd64_v3`、`arm64`）：

```bash
# Debian / Ubuntu 安装 .deb 包（以现代 CPU amd64_v3 为例，通用老机器可换为 linux_amd64.deb，ARM 换为 linux_arm64.deb）
VER=$(curl -fsSL https://api.github.com/repos/Sunshow/lazynft/releases/latest | grep -oE '"tag_name": *"v[^"]+"' | head -1 | cut -d'"' -f4 | sed 's/^v//')
curl -fLO "https://github.com/Sunshow/lazynft/releases/latest/download/lazynft_${VER}_linux_amd64_v3.deb"
sudo apt install "./lazynft_${VER}_linux_amd64_v3.deb"

# 或在任意发行版（Debian / Ubuntu / RHEL / Rocky / Alpine / Arch）直接拉取静态单文件：
sudo curl -fLo /usr/local/bin/lazynft https://github.com/Sunshow/lazynft/releases/latest/download/lazynft-linux-amd64 && sudo chmod +x /usr/local/bin/lazynft
# 现代 CPU 高性能版 (x86-64-v3 / Haswell+ / Zen1+)：
sudo curl -fLo /usr/local/bin/lazynft https://github.com/Sunshow/lazynft/releases/latest/download/lazynft-linux-amd64_v3 && sudo chmod +x /usr/local/bin/lazynft
# ARM64 服务器版：
sudo curl -fLo /usr/local/bin/lazynft https://github.com/Sunshow/lazynft/releases/latest/download/lazynft-linux-arm64 && sudo chmod +x /usr/local/bin/lazynft
```

### 方式二：通过 `go install` 一键安装（需 Go 1.24+）

```bash
go install github.com/sunshow/lazynft/cmd/lazynft@latest
```

### 方式三：源码编译

```bash
# 编译当前本机二进制
make build

# 一键交叉编译 Linux (amd64 / amd64_v3 / arm64) 静态单文件
make cross
```

编译产物位于 `./lazynft` 以及 `./dist/` 目录下（`CGO_ENABLED=0` 纯静态编译，直接拷到任何服务器即可运行）。

### 常见启动方式

```bash
# 1. 自动模式（Linux root/sudo 下直连本机内核；macOS/Windows 下自动启动交互沙盒编排器）
./lazynft

# 2. Linux 服务器上直接管理本机防火墙
sudo ./lazynft

# 3. 在 macOS / Windows / Linux 上通过 SSH 远程管理 Linux 服务器防火墙
./lazynft --ssh root@192.168.1.10
./lazynft --ssh my-prod-server          # 支持 ~/.ssh/config 主机别名与免密密钥

# 4. 加载现有 /etc/nftables.conf 或 `nft -j list ruleset` JSON 文件进行可视化浏览与编辑
./lazynft --file /etc/nftables.conf

# 5. 打开全新空白沙盒画布从零编排并导出脚本
./lazynft --sandbox --empty
```

---

## ⌨️ 核心快捷键速览

| 按键 | 功能说明 |
| :--- | :--- |
| `1` / `2` / `3` / `4` (或 `[` `]`) | 切换四大工作区：**规则浏览** / **快捷场景向导** / **待提交事务** / **全量脚本与速查** |
| `Tab` / `h` `l` / `←` `→` | 在左侧【表·链·集合树】与右侧【规则/元素列表】之间切换焦点 |
| `j` `k` / `↑` `↓` | 上下移动选择项 |
| **`a`** | **在当前链打开可视化规则构建器**（选中集合时为批量添加 IP/端口元素） |
| `i` / `e` (`Enter`) | `i`：在当前规则前插入新规则 ｜ `e` / `Enter`：可视化编辑替换当前规则 |
| **`n`** | 打开**新建表 / 新建链 / 新建集合**向导 |
| `t` / `p` | `t`：一键切换规则 `ACCEPT ↔ DROP` ｜ `p`：切换当前链默认策略 `ACCEPT ↔ DROP` |
| `K` / `J` (`Shift+↑/↓`) | 上移 / 下移当前规则的执行顺序 |
| `d` / `F` | `d`：删除选中规则/元素/表/链 ｜ `F`：清空（flush）当前链或表 |
| `/` | 按端口号、IP、动作或备注实时搜索过滤规则（`Esc` 清除） |
| **`y`** / `Y` | `y`：复制当前项的 Shell 安全 `sudo nft '...'` 命令 ｜ `Y`：复制全量 `/etc/nftables.conf` 脚本 |
| `u` | 撤销最近一条待提交操作（Undo） |
| **`c`** / **`S`** | `c`：执行 `nft -c` 语法预检（Dry-Run） ｜ `S`：单次原子事务提交生效（`nft -f -`） |
| **`C`** / `w` / `r` | `C`：切换连接目标（远程 SSH / 本机 / 沙盒） ｜ `w`：导出 `.nft` 文件 ｜ `r`：刷新重读 |
| `L` / `?` / `q` | `L`：一键切换 **中文 / English** ｜ `?`：快捷键帮助面板 ｜ `q`：安全退出 |
