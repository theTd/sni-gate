# sni-gate deploy kit（生产对齐版）

本目录保存 OpenWrt 软路由（`gateway` / `10.0.0.1`）与出口 VPS（`crystal` / `203.0.113.10`）的完整部署脚本与无密模板。从零重建步骤请先阅读仓库根目录 [README.md](../README.md)。

## 生产拓扑与端口

| 组件 | 位置 | 监听 | 说明 |
|---|---|---|---|
| `sing-box`（Trojan+TLS v1.14+） | `crystal` VPS | `[::]:2053` | `auth_user` 分流：`crystal-direct` → `out-direct`；`crystal-cf-warp` → 原生 WireGuard `out-cf-warp` |
| Nginx `sni-healthz` | `crystal` VPS | `0.0.0.0:8080` / `[::]:8080` | `GET /healthz` → `204`，供 Mihomo `TRANSIT-JP` 健康探测 |
| Caddy `approve.*` | `gateway` 路由器 | `tcp4/0.0.0.0:443` | Basic Auth 反代 `127.0.0.1:18080` |
| `sni-gate` | `gateway` 路由器 | `127.0.0.1:18080`（UI）/ `0.0.0.0:18443`（TPROXY TCP+UDP） | 内联 SNI 审批网关（`fwmark 0x200/0x200` → `table 102`, `pref 5090`） |
| Mihomo listeners | `gateway` 路由器 | `127.0.0.1:7900` / `:7901` / `:7902` | `exit-default`（crystal）、`tw-res`（台湾住宅 SOCKS5，经 `TRANSIT-JP`）、`cf-warp`（crystal WARP） |
| Mihomo Normal TPROXY | `gateway` 路由器 | `[::]:7893`（TCP+UDP） | Phase 4 普通设备透明代理（`fwmark 0x100/0x100` → `table 100`, `pref 5100`） |
| Mihomo Mixed / DNS / API | `gateway` 路由器 | `:7898` / `:1053` / `:9092` | 本地混合代理、DNS 分流、`sni-gate` 同步 API（`routing-mark: 255` → `pref 5205`） |

> 注：Phase 4 已彻底退役 `shadowsocks-libev`（`ss-redir`）、`ss-udp-helper`（`uot2`）与 Mihomo `Meta` TUN / `table 200`，**生产模板单一事实源为 `deploy/router/mihomo.yml.tmpl`**。

## 目录清单

```text
deploy/
├── README.md
├── vps/
│   ├── sing-box-crystal.json.tmpl      # Trojan+TLS :2053 + WireGuard out-cf-warp 模板
│   ├── sing-box-sni.service            # /etc/systemd/system/sing-box-sni.service
│   ├── nginx-sni-healthz.conf          # /etc/nginx/sites-available/sni-healthz (:8080/healthz)
│   ├── healthz-caddy.Caddyfile.tmpl    # 可选 Caddy 版 :8080/healthz
│   ├── register-warp.py                # 注册免费 Cloudflare WARP 账号并打印 WARP_* 变量
│   └── setup-crystal-vps.sh            # VPS 预检 / 渲染 / 写 systemd 单元脚本
└── router/
    ├── mihomo.yml.tmpl                 # 生产 /etc/mihomo.yml 全量模板（无密钥）
    ├── mihomo.init                     # /etc/init.d/mihomo
    ├── mihomo-normal-tproxy-fw.sh      # /usr/sbin/mihomo-normal-tproxy-fw.sh (含 chnroute + domain_direct4 内核直连绕行)
    ├── firewall.mihomo-normal          # /etc/firewall.mihomo-normal (fw3 include，校验 SNI_GATE 后挂载 MIHOMO_NORMAL)
    ├── sni-gate.config.yaml            # /etc/sni-gate/config.yaml
    ├── sni-gate.runtime.json.example   # /etc/sni-gate/runtime.json 基线
    ├── sni-gate.init                   # /etc/init.d/sni-gate (procd，PATH 含 /usr/local/bin 供 tailscale 发现)
    ├── sni-gate-fw.sh                  # /usr/sbin/sni-gate-fw.sh (eth0 + tailscale0, IPv6 按 MAC 精准阻断)
    ├── firewall.sni-gate               # /etc/firewall.sni-gate (fw3 include)
    ├── doh-baseline.json               # 11 条 DoH 阻断基线规则
    ├── domain-direct4-export.sh        # /usr/sbin/domain-direct4-export.sh
    ├── refresh-proxy-stack.sh          # /root/scripts/refresh-proxy-stack.sh (每日 07:55 cron)
    ├── caddy-approve.snippet           # approve.* Caddy v2 站点块模板
    ├── phase0-backup.sh                # 改动前快照脚本
    ├── rollback-phase3.sh              # 回滚沙箱脚本
    └── rollback-phase4.sh              # 回滚 Phase 4 脚本
```

## 运维红线与排坑备忘

1. **绝不在线执行 `fw3 reload` 或 `ip rule flush`**：修改防火墙链统一通过 `/usr/sbin/sni-gate-fw.sh apply` 与 `/usr/sbin/mihomo-normal-tproxy-fw.sh apply` 原子重放。
2. **变更 `/etc/mihomo.yml` 必须走完整重启**：先 `/usr/local/bin/mihomo -t -d /root -f /etc/mihomo.yml.new` 校验通过，原子替换后执行 `/etc/init.d/mihomo restart`；避免用 `PUT /configs?force=true` 导致监听重建异常。
3. **`10.0.0.0/24` 绝不进入代理集合**：管理网段永远不在 `sni_gate_src` 与 `mihomo_normal_src` 中；`MIHOMO_NORMAL` 首条规则必须保留 `-i pppoe-wan -j ACCEPT` 防止 ISP CGNAT（`100.64.0.0/10`）回流。
4. **DoH 规则不导出到 Mihomo**：`pkg/rules/export.go` 固定将 `exit-deny.txt` 写空，防止 Mihomo `dns.respect-rules: true` 误杀国内 DoH 上游；11 条 DoH 规则由 `sni-gate` 内联执行，且受 `IsDoHProtection` 保护不会被「清空所有规则」删除。
5. **明文 SOCKS5 出口走加密前置**：家宽裸连海外明文 SOCKS5（如 `tw-res`）易触发动态封断，需在 Mihomo 中保持 `dialer-proxy: TRANSIT-JP`；同时 `sni-gate` 保持 `force_quic_reject: true`（防无 SNI 的 UDP/443 QUIC 绕过出口规则）。STUN（RFC 5389）默认会被带进出口决策，若发现 Tailscale STUN 把住宅代理并发打满，就把 `stun_action` 收紧为 `exit-deny`（`sni-gate.runtime.json.example` 里当前锁定的基线仍是 `tw-res`）。
6. **`pppoe-wan` MTU 保持 `1452`**：宽带路径 MTU 上限 1460B，设为 `1452` 可避免 IPv6 TLS 握手/大包超时。

## 离线校验命令

```sh
go test -count=1 ./...
python3 scripts/render-configs.py --dummy --out build_test && rm -rf build_test
python3 scripts/check-secrets.py
```
