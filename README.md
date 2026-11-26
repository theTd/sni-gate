# sni-gate — 多出口透明代理与内联 SNI 审批网关（全栈重建仓库）

本仓库完整打包了 OpenWrt 软路由（`gateway`）与自建出口 VPS（`crystal`）上的整套网络方案，包含：

- **`sni-gate` Go 源码与内嵌审批 Web UI**：非 TLS 终止的内联 SNI/HTTP/QUIC/STUN 嗅探审批网关，支持多出口路由、工作模式热切换、沙箱网段/Tailscale 节点管理、DoH 保护规则防误删与 Mihomo `rule-provider` 自动同步；
- **路由器侧部署脚本与模板（`deploy/router/`）**：Phase 4 纯 Mihomo TPROXY + `sni-gate` 双链防火墙、fw3 持久化 include、每日维护脚本、DoH 基线规则、Caddy 审批入口模板；
- **VPS 侧部署脚本与模板（`deploy/vps/`）**：`sing-box`（Trojan+TLS `:2053`，`crystal-direct` + 原生 Cloudflare WARP WireGuard `out-cf-warp`）、Nginx `/healthz`（`:8080`）、WARP 免费账号注册脚本与 systemd 服务单元；
- **构建、渲染与密钥防泄漏工具（`scripts/`）**：零第三方依赖的模板渲染器、Linux 静态交叉编译脚本、DoH 基线导入脚本、以及自动化密钥扫描器。

> **安全约定**：仓库内**绝不存放任何真实密钥、密码、私钥、bcrypt 哈希或订阅 URL**。所有机密统一由本地未入库的 `secrets.env` 注入并渲染到被 `.gitignore` 忽略的 `build/` 目录。

---

## 一、架构与流量拓扑

```text
LAN (eth0) / Tailscale (tailscale0, 100.64.0.0/10)
  │
  ├─ [命中 ipset sni_gate_src] ──► mangle SNI_GATE (mark 0x200 -> table 102, pref 5090)
  │                                  ├─ DNS/53 ──► nat SNI_GATE_NAT DNAT 10.0.0.1:53
  │                                  ├─ IPv6   ──► ip6tables SNI_GATE_V6_FWD 按 MAC REJECT
  │                                  ├─ 出网兜底 ──► filter SNI_GATE_FWD fail-closed REJECT
  │                                  └─ TCP/UDP ──► TPROXY 0.0.0.0:18443 (sni-gate)
  │                                                  ├─ DoH 保护规则 (11条, 仅内联执行) ──► DROP/RST
  │                                                  ├─ 默认直连域名 (~110k) / exit-direct ──► WAN (SO_MARK=255)
  │                                                  ├─ STUN (RFC 5389) ──► stun_action (默认 exit-deny)
  │                                                  ├─ 纯 IP 无 SNI ──► 127.0.0.1:7898 (默认分流)
  │                                                  ├─ 审批通过 ──► :7900 exit-default
  │                                                  │             ├─ :7901 tw-res
  │                                                  │             └─ :7902 cf-warp
  │                                                  └─ 未匹配 ──► 写入审批队列并断开 (或免审批出口)
  │
  └─ [命中 ipset mihomo_normal_src，排除 10.0.0.0/24 与 pppoe-wan 入向]
       └─► mangle MIHOMO_NORMAL (内核直连放行 mihomo_cn_bypass + domain_direct4，非 10.10.10.0/24)
             └─► mark 0x100 -> table 100, pref 5100 ──► TPROXY :7893 (Mihomo)
                   ├─ RULE-SET: exit-default / tw-res / cf-warp / exit-direct
                   ├─ RULE-SET: direct4 / GEOSITE,CN / RULE-SET,chnroute / GEOIP,CN ──► 直连 (ipv4)
                   └─ MATCH ──► 出口-默认

出口落地（零机场直出，机场仅作 TRANSIT-JP 加密前置）：
  • exit-default (:7900) ──► TRANSIT-JP ──► crystal:2053 (Trojan crystal-direct)  ──► crystal 直出
  • cf-warp      (:7902) ──► TRANSIT-JP ──► crystal:2053 (Trojan crystal-cf-warp) ──► sing-box WireGuard (Cloudflare WARP)
  • tw-res       (:7901) ──► TRANSIT-JP ──► 住宅 SOCKS5 (TW, TCP+UDP)             ──► 台湾落地 IP
```

### 关键不变量（重建与运维红线）

| 项 | 生产锁定值 | 说明 |
|---|---|---|
| `sni-gate` TPROXY | fwmark `0x200/0x200` → `table 102`, `ip rule pref 5090`, `:18443` | 必须位于 `mangle PREROUTING` 前两位（`eth0`、`tailscale0`） |
| Normal TPROXY | fwmark `0x100/0x100` → `table 100`, `ip rule pref 5100`, `:7893` | 紧随 `SNI_GATE` 之后（第 3 位）；第 1 条规则 `-i pppoe-wan -j ACCEPT` 防止 ISP CGNAT 误入 |
| Mihomo / 直连标记 | `routing-mark: 255` (`0xff`) → `ip rule pref 5205` → `main` | 防止代理回环 |
| 管理网段保护 | `10.0.0.0/24` 绝不进入 `sni_gate_src` / `mihomo_normal_src` | `protected_ips` 锁定 `10.0.0.1` 与网关 Tailscale IP |
| `pppoe-wan` MTU | `1452`（UCI `network.wan.mtu='1452'`） | 避免宽带链路 1460B 路径 MTU 黑洞导致 IPv6/TLS 超时 |
| DoH `exit-deny` 规则 | 仅在 `sni-gate` 内联执行，**不导出**到 Mihomo `exit-deny.txt` | 避免 Mihomo `dns.respect-rules: true` 拒绝自身国内 DoH 上游（`alidns`/`doh.pub`） |
| 批量清空保护 | `POST /api/rules/clear` 自动跳过全部 DoH 保护规则 | 防止误清空后浏览器通过 DoH 绕过路由器 DNS |
| Mihomo 变更生效 | 用 `mihomo -t` 校验后执行 `/etc/init.d/mihomo restart` | **不要**用 `PUT /configs?force=true` 替代完整重启，避免重建 TPROXY 监听异常 |

---

## 二、仓库目录结构

```text
.
├── cmd/sni-gate/                     # CLI 入口（serve / doctor / probe / rules / load）
├── pkg/                              # 核心包：sniff / rules / gate / queue / sandbox / config / ui
├── scripts/
│   ├── build.sh / build.ps1          # Linux amd64 静态编译与 SHA-256 校验
│   ├── render-configs.py             # 读取 secrets.env 渲染全部模板到 build/（支持 --dummy 离线校验）
│   ├── seed-doh-rules.sh             # 幂等导入 11 条 DoH 保护规则到 sni-gate API
│   └── check-secrets.py              # 密钥与敏感信息扫描器（防误提交）
├── deploy/
│   ├── README.md                     # 部署细则与排障参考
│   ├── router/
│   │   ├── mihomo.yml.tmpl           # Phase 4 Mihomo 全量模板（无明文密钥）
│   │   ├── mihomo.init               # /etc/init.d/mihomo
│   │   ├── mihomo-normal-tproxy-fw.sh# /usr/sbin/mihomo-normal-tproxy-fw.sh
│   │   ├── firewall.mihomo-normal    # /etc/firewall.mihomo-normal (fw3 include)
│   │   ├── sni-gate.config.yaml      # /etc/sni-gate/config.yaml
│   │   ├── sni-gate.runtime.json.example # 运行时开关基线（force_quic_reject=true, ip_only_action=socks5://127.0.0.1:7898, stun_action=tw-res）
│   │   ├── sni-gate.init             # /etc/init.d/sni-gate (procd，含 /usr/local/bin PATH)
│   │   ├── sni-gate-fw.sh            # /usr/sbin/sni-gate-fw.sh (含 Tailscale 支持)
│   │   ├── firewall.sni-gate         # /etc/firewall.sni-gate (fw3 include)
│   │   ├── doh-baseline.json         # 11 条 DoH 阻断基线规则
│   │   ├── domain-direct4-export.sh  # /usr/sbin/domain-direct4-export.sh
│   │   ├── refresh-proxy-stack.sh    # /root/scripts/refresh-proxy-stack.sh (每日 07:55 定时任务)
│   │   ├── caddy-approve.snippet     # Caddy approve.* 站点块模板
│   │   ├── phase0-backup.sh          # 改动前快照脚本
│   │   └── rollback-phase3.sh / rollback-phase4.sh # 回滚脚本
│   └── vps/
│       ├── sing-box-crystal.json.tmpl# crystal sing-box v1.14+ 配置模板（Trojan :2053 + WARP WireGuard）
│       ├── sing-box-sni.service      # /etc/systemd/system/sing-box-sni.service
│       ├── nginx-sni-healthz.conf    # /etc/nginx/sites-available/sni-healthz (:8080/healthz -> 204)
│       ├── healthz-caddy.Caddyfile.tmpl # 可选 Caddy 版 :8080/healthz
│       ├── register-warp.py          # 注册免费 Cloudflare WARP 账号并输出 WARP_* 变量
│       └── setup-crystal-vps.sh      # crystal 预检/渲染/装服务脚本
├── secrets.env.example               # 全部环境变量模板
└── .gitignore                        # 严格屏蔽密钥、渲染输出、编译产物与本机状态
```

---

## 三、从零重建步骤

### 第 1 步：准备本地密钥文件并测试渲染

```sh
cp secrets.env.example secrets.env
# 编辑 secrets.env，填写真实密码、订阅 URL、WARP 凭证、TW 住宅 SOCKS5 与 Caddy bcrypt 哈希
# 如需在 VPS 上新注册免费 Cloudflare WARP 凭证：
python3 deploy/vps/register-warp.py

# 渲染全部配置到 build/（已入 .gitignore）
python3 scripts/render-configs.py --env secrets.env --out build
```

离线自检（无需真实密钥）：

```sh
go test -count=1 ./...
python3 scripts/render-configs.py --dummy --out build_test && rm -rf build_test
python3 scripts/check-secrets.py
```

### 第 2 步：编译 `sni-gate` Linux 静态二进制

```sh
# Linux / macOS / Git Bash
sh scripts/build.sh

# Windows PowerShell
.\scripts\build.ps1
```

产物位于 `dist/sni-gate-linux-amd64`（纯静态 `CGO_ENABLED=0`，可直接运行在 OpenWrt x86_64 上）。

### 第 3 步：重建出口 VPS（`crystal`）

前提：Debian/Ubuntu x86_64，已安装 `sing-box`（`>= 1.14.0` 至 `/usr/local/bin/sing-box`）、`nginx`，且 TLS 证书已就位（如 `/etc/sing-box/certs/example.com.{fullchain,key}`）。

1. **上传配置与单元**：
   - `build/vps/sing-box-config.json` → `/etc/sing-box/config.json`（`chmod 600`）
   - `deploy/vps/sing-box-sni.service` → `/etc/systemd/system/sing-box-sni.service`
   - `deploy/vps/nginx-sni-healthz.conf` → `/etc/nginx/sites-available/sni-healthz` 并软链到 `/etc/nginx/sites-enabled/sni-healthz`
2. **校验并启动**：
   ```sh
   /usr/local/bin/sing-box check -c /etc/sing-box/config.json
   systemctl daemon-reload
   systemctl enable --now sing-box-sni.service
   nginx -t && systemctl reload nginx
   ```
3. **验证**：
   ```sh
   systemctl is-active sing-box-sni.service
   curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/healthz   # 期望 204
   ss -tulpn | grep -E ':(2053|8080)\b'
   ```

### 第 4 步：重建 OpenWrt 路由器（`gateway`）

前提：OpenWrt x86_64 已安装 `iptables-mod-tproxy`、`ipset`、`curl`、`caddy`、`/usr/local/bin/mihomo`（v1.19.x）、`/etc/chinadns_chnroute.txt` 以及国内 `dnsmasq.d/*.conf` 域名直连表。

1. **固化 WAN MTU（防 IPv6/TLS 路径 MTU 黑洞）**：
   ```sh
   uci set network.wan.mtu='1452'
   uci commit network
   ip link set dev pppoe-wan mtu 1452
   ```
2. **部署 Mihomo 与 Normal TPROXY**：
   - `build/router/mihomo.yml` → `/etc/mihomo.yml`（`chmod 600`）
   - `deploy/router/mihomo.init` → `/etc/init.d/mihomo`（`chmod 755`）
   - `deploy/router/mihomo-normal-tproxy-fw.sh` → `/usr/sbin/mihomo-normal-tproxy-fw.sh`（`chmod 755`）
   - `deploy/router/firewall.mihomo-normal` → `/etc/firewall.mihomo-normal`（`chmod 755`）
   - `deploy/router/domain-direct4-export.sh` → `/usr/sbin/domain-direct4-export.sh`（`chmod 755`）
   - `deploy/router/refresh-proxy-stack.sh` → `/root/scripts/refresh-proxy-stack.sh`（`chmod 755`）
   - 预建规则文件目录与空 provider 文件：
     ```sh
     mkdir -p /root/.config/mihomo/rules
     for f in exit-deny exit-default tw-res cf-warp exit-direct direct4 chnroute; do
       touch "/root/.config/mihomo/rules/${f}.txt"
     done
     grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' /etc/chinadns_chnroute.txt > /root/.config/mihomo/rules/chnroute.txt
     ```
   - 校验并启动 Mihomo：
     ```sh
     /usr/local/bin/mihomo -t -d /root -f /etc/mihomo.yml
     /etc/init.d/mihomo enable
     /etc/init.d/mihomo restart
     ```
3. **部署 `sni-gate`、防火墙与审批 Web UI**：
   - `dist/sni-gate-linux-amd64` → `/usr/bin/sni-gate`（`chmod 755`）
   - `deploy/router/sni-gate.config.yaml` → `/etc/sni-gate/config.yaml`（`chmod 600`）
   - `deploy/router/sni-gate.runtime.json.example` → `/etc/sni-gate/runtime.json`（`chmod 600`）
   - `build/router/mihomo.secret` → `/etc/sni-gate/mihomo.secret`（`chmod 600`）
   - `deploy/router/sni-gate.init` → `/etc/init.d/sni-gate`（`chmod 755`）
   - `deploy/router/sni-gate-fw.sh` → `/usr/sbin/sni-gate-fw.sh`（`chmod 755`）
   - `deploy/router/firewall.sni-gate` → `/etc/firewall.sni-gate`（`chmod 755`）
   - 将 `build/router/caddy-approve.snippet` 合入 `/etc/caddy/Caddyfile` 并重载 Caddy。
   - 校验并启动 `sni-gate`：
     ```sh
     /usr/bin/sni-gate doctor --config /etc/sni-gate/config.yaml
     /etc/init.d/sni-gate enable
     /etc/init.d/sni-gate restart
     ```
4. **导入 11 条 DoH 保护基线规则**：
   ```sh
   sh scripts/seed-doh-rules.sh deploy/router/doh-baseline.json
   ```
5. **注册 fw3 持久化与定时维护（严格顺序：先 `SNI_GATE`，再 `MIHOMO_NORMAL`）**：
   ```sh
   uci set firewall.sni_gate=include
   uci set firewall.sni_gate.path='/etc/firewall.sni-gate'
   uci set firewall.sni_gate.reload='1'
   uci set firewall.mihomo_normal=include
   uci set firewall.mihomo_normal.type='script'
   uci set firewall.mihomo_normal.path='/etc/firewall.mihomo-normal'
   uci set firewall.mihomo_normal.reload='1'
   uci set firewall.mihomo_normal.enabled='1'
   uci commit firewall

   /usr/sbin/sni-gate-fw.sh apply
   /usr/sbin/mihomo-normal-tproxy-fw.sh apply
   ```
   确认 `/etc/crontabs/root` 包含每日维护：
   ```cron
   55 7 * * * /bin/sh /root/scripts/refresh-proxy-stack.sh
   ```

---

## 四、上线验证清单

在路由器上逐项核对：

```sh
# 1. 进程与监听
pidof mihomo sni-gate dnsmasq
# 2. 防火墙顺序（前两行必须是 SNI_GATE，第 3 行是 MIHOMO_NORMAL）
iptables -t mangle -S PREROUTING | head -n 5
# 3. 路由规则与 WAN MTU
ip rule show | grep -E '^(5090|5100|5205):'
ip link show pppoe-wan | grep 'mtu 1452'
# 4. sni-gate 状态、DoH 保护计数与 Mihomo 同步校验
curl -fsS http://127.0.0.1:18080/api/status
curl -fsS -X POST http://127.0.0.1:18080/api/sync     # 期望 verified: true
# 5. 三大出口端到端验证
curl -fsS -m 8 -x socks5h://127.0.0.1:7900 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|loc|colo|warp)='
curl -fsS -m 8 -x socks5h://127.0.0.1:7901 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|loc|colo|warp)='
curl -fsS -m 8 -x socks5h://127.0.0.1:7902 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|loc|colo|warp)='
# 6. UDP ASSOCIATE 验证
sni-gate probe udp --proxy 127.0.0.1:7900 --target 8.8.8.8:53
sni-gate probe udp --proxy 127.0.0.1:7902 --target 8.8.8.8:53
# 7. 国内 / 海外 DNS 验证
nslookup www.baidu.com 127.0.0.1
nslookup www.google.com 127.0.0.1
```

浏览器访问 `https://<APPROVE_DOMAIN>`，确认待审批队列、已生效规则（含 11 条 `DoH 保护` 标签）、沙箱范围与工作模式切换均正常。

---

## 五、备份、回滚与运维红线

### 5.1 动手之前先快照

任何改动（换二进制、改 `mihomo.yml`、调防火墙）之前，先在路由器上留一份可比对的状态：

```sh
deploy/router/phase0-backup.sh --label phase0          # 默认落到 /root/sni-gate-backup/<时间戳>-phase0
```

快照包含 `etc/`、`iptables.save`、`ip6tables.save`、`ipset.save`、`ip rule show`、`ip route show table {main,100,102}`、
`sysctl`、监听端口、完整进程表与 `uci export network/firewall`，另附 `MANIFEST.txt` 说明本次采集项与失败项。

### 5.2 回滚路径

```sh
# 只撤沙箱（保留 Mihomo / Normal TPROXY，把设备放回普通直连/透明代理）
deploy/router/rollback-phase3.sh --from /root/sni-gate-backup/<快照目录> --dry-run
deploy/router/rollback-phase3.sh --from /root/sni-gate-backup/<快照目录>

# 撤整个 Phase 4（Normal TPROXY 下线，恢复旧 ss-redir/uot2 组）
deploy/router/rollback-phase4.sh --from /root/sni-gate-backup/<快照目录> --dry-run
deploy/router/rollback-phase4.sh --from /root/sni-gate-backup/<快照目录>
```

两个脚本都支持 `--dry-run` 先看动作、`--latest` 直接取最近一份快照；它们**不会**执行 `ip rule flush`，
只按 pref 逐条删除自己负责的规则。

### 5.3 绝不做的事

| 禁止动作 | 原因 / 正确做法 |
|---|---|
| 在线执行 `fw3 reload`（`/etc/init.d/firewall reload`） | 会瞬时清掉自建链，沙箱出现 fail-open 窗口；改规则统一走 `/usr/sbin/sni-gate-fw.sh apply` 与 `/usr/sbin/mihomo-normal-tproxy-fw.sh apply`（`iptables-restore --noflush` 单次 COMMIT 原子替换） |
| `ip rule flush` / `ip route flush table all` | 会连 `pref 5205`（`0xff` → `main`）一起清掉，Mihomo 自身流量立刻回环；只按 pref 精确增删 |
| 用 `PUT /configs?force=true` 热加载 mihomo 配置 | 会重建 TPROXY 监听并打断现有连接；正确顺序是 `mihomo -t` 校验 → 原子替换 `/etc/mihomo.yml` → `/etc/init.d/mihomo restart` |
| 把 `10.0.0.0/24`、`pppoe-wan` 入向流量纳入代理集合 | 管理面断流后只能现场接显示器；`sni_gate_src` / `mihomo_normal_src` 永远排除管理网段，`MIHOMO_NORMAL` 首条保留 `-i pppoe-wan -j ACCEPT` |
| 把真实密钥写进仓库或模板 | CI 会被 `python scripts/check-secrets.py` 拦下；机密只进 `secrets.env`（已 ignore）与 `build/`（已 ignore） |
| 只备份二进制、不备份 `state.json` | 审批规则与 DoH 保护规则都在 `/etc/sni-gate/state.json`；换机前先 `cp -p` 一份，否则 11 条 DoH 基线要用 `scripts/seed-doh-rules.sh` 重新种 |

### 5.4 建议的备份额度

- 路由器：`/etc/sni-gate/{config.yaml,state.json,journal.jsonl}`、`/etc/mihomo.yml`、`/etc/caddy/Caddyfile`、
  `/etc/config/{network,firewall,dhcp}`、`/etc/dnsmasq.d/*`、`/etc/chinadns_chnroute.txt`；
- VPS：`/etc/sing-box/config.json`、`/etc/systemd/system/sing-box-sni.service`、
  `/etc/nginx/sites-available/sni-healthz`（证书与私钥单独按密钥管理流程备份，不进 Git）。

