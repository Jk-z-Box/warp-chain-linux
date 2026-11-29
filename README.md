# warp-chain-linux

面向 **中国大陆纯国内 IP VPS** 的 **Cloudflare WARP MASQUE 节点优选 + 多协议链式代理出口 + 多协议入站接入** 一体化服务与 Web 管理控制台。

## 核心架构与特性

```text
客户端设备 (VMess / VLESS / Trojan / Shadowsocks / Hysteria2 / TUIC / Mixed)
    │
    ▼
sing-box v1.14+ (多协议入站 + 按入站绑定出口路由 + 多协议链式出站 detour)
    │
    ├──► 多槽位热备 Usque MASQUE 池 (127.0.0.1:10801..10803, TCP + UDP ASSOCIATE)
    │      ├── Blue-Green 原子热切换 (Clash API 零断流切换 + 旧连接优雅排空)
    │      └── H3 (QUIC) + H2 (TCP 443) 双栈热备，抗晚高峰 UDP QoS
    │
    ▼
Cloudflare WARP 边缘节点 (由 WarpScout + cfnat 三级渐进式健康巡检持续优选)
    │
    ▼
海外链式代理服务器 (SOCKS5 / VMess / VLESS / Trojan / SS / Hysteria2 / TUIC / WireGuard)
    │
    ▼
互联网 (干净海外落地出口)
```

- **WARP MASQUE 专用优选池**：内置 `162.159.198.0/24`、`162.159.199.0/24` 及 IPv6 MASQUE 网段，支持同步 GitHub 社区池（如 `ircfspace/endpoint`）、自定义 CIDR 与 `vernette/warpscout` 真实隧道探测 + `find-sni`。
- **cfnat 风格三级渐进巡检**：`FULL (30s)` → `MEDIUM (90s)` → `LIGHT (180s)`，失败立即回升复测并指数退避冷却；结合防抖阈值（分数领先幅度 + 冷却期）避免频繁切节点抖动。
- **全协议链式与 UDP 支持**：基于 `Diniboy1123/usque` (`SOCKS5 TCP + UDP ASSOCIATE`) 与 `sing-box v1.14+`，全面支持 `VMess`、`VLESS (TLS/Reality)`、`Trojan`、`Shadowsocks`、`SOCKS5`、`HTTP`、`Hysteria2`、`TUIC`、`WireGuard`、`Mixed`。
- **开箱即用 Web 管理控制台**：单二进制内嵌 Vue 3 管理面板，支持运行总览、实时日志（WebSocket）、候选池 Pin/Ban/历史曲线、链式节点穿透 WARP 实测、入站二维码与 Clash/URI 聚合订阅。
- **命令行管理菜单 (`warpctl`)**：支持运行状态查看、启停重启、触发扫描、节点列表与切换、配置与密码修改、一键在线更新与一键卸载。

## 一键部署

### 标准 GitHub 安装（海外/网络通畅机器）

```bash
bash -c 'set -e; tmp=$(mktemp -d); curl -fsSL https://github.com/Jk-z-Box/warp-chain-linux/releases/latest/download/warp-chain-linux-latest.tar.gz -o "$tmp/pkg.tar.gz"; tar -xzf "$tmp/pkg.tar.gz" -C "$tmp"; cd "$tmp/warp-chain-linux"; sudo bash scripts/install.sh'
```

### 中国大陆 VPS 镜像加速安装

```bash
bash -c 'set -e; tmp=$(mktemp -d); curl -fsSL https://ghfast.top/https://github.com/Jk-z-Box/warp-chain-linux/releases/latest/download/warp-chain-linux-latest.tar.gz -o "$tmp/pkg.tar.gz"; tar -xzf "$tmp/pkg.tar.gz" -C "$tmp"; cd "$tmp/warp-chain-linux"; sudo bash scripts/install.sh --mirror https://ghfast.top'
```

安装过程支持交互设置 Web 端口、管理员账号密码、CLI 密码、IP 协议栈、传输偏好（`auto`/`h3`/`h2`）、NAT 外部地址、默认 VMess 入站端口以及 BBR/UDP 缓冲区优化。

## 命令行管理 (`warpctl`)

直接输入 `warpctl` 打开交互式管理菜单，或使用快捷子命令：

```bash
warpctl                # 打开交互管理菜单
warpctl status         # 查看服务、WARP 主备槽位、落地 IP 与扫描状态
warpctl start|stop|restart
warpctl scan           # 触发含带宽测速的深度优选
warpctl nodes          # 查看 Top 15 优选 WARP Endpoint
warpctl switch [id]    # 零断流切换指定 Endpoint
warpctl config         # 修改端口/密码/传输偏好/镜像源
warpctl logs           # 实时查看运行日志
warpctl doctor         # 环境与 sing-box 配置自检
warpctl update         # 检查并一键在线更新
warpctl uninstall      # 一键停止并卸载
```

## 致谢

- [Diniboy1123/usque](https://github.com/Diniboy1123/usque)
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- [vernette/warpscout](https://github.com/vernette/warpscout)
- [Jk-z-Box/cfnat-linux](https://github.com/Jk-z-Box/cfnat-linux)
