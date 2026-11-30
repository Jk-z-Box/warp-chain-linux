# warp-chain-linux

面向 **IPv4 / IPv6 双栈及纯 IPv6 VPS（含中国大陆纯国内 IP VPS）** 的 **Cloudflare WARP (MASQUE + WireGuard UDP) 节点优选 + 流媒体/AI 解锁监控 + 多协议链式代理出口 + 多协议入站接入** 一体化服务与 Web 管理控制台。

## 核心架构与特性

```text
客户端设备 (VMess / VLESS / Trojan / Shadowsocks / Hysteria2 / TUIC / Mixed)
    │
    ▼
sing-box v1.14+ (多协议入站 + 按入站绑定出口路由 + 多协议链式出站 detour)
    │
    ├──► 多槽位热备 WARP 隧道池 (MASQUE + WireGuard UDP 双模, 双栈 IPv4/IPv6 出口)
    │      ├── 延迟优先主备切换 (Clash API 零断流切换 + 旧连接优雅排空)
    │      ├── 流媒体 / AI 解锁监控 (ChatGPT / Claude / Gemini / Netflix / YouTube / Disney+)
    │      └── 解锁失效自动三层轮换 WARP 出口，不触碰宿主机路由/Tailscale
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

- **纯 IPv6 / 双栈自动适配**：安装脚本自动识别纯 IPv6 VPS（无需手动处理 `github.com` 无 AAAA 解析问题），自动探测 IPv6 GitHub 镜像、绑定 `[::]:8790` / `::` 双栈监听并启用 IPv6 WARP 优选。
- **WARP MASQUE + WireGuard UDP 双引擎池**：支持 MASQUE (H3/H2) 与原生 WireGuard UDP Endpoint，默认开启 WARP 双栈出口（IPv4 + IPv6 可选），多槽位按延迟排名热备。
- **流媒体 / AI 解锁检测监控**：支持自定义开关与多选目标服务（ChatGPT、Claude、Gemini、Netflix、YouTube、Disney+），解锁失效时自动轮换健康槽位与优选节点。
- **全协议链式与宿主机零侵入**：基于 `Diniboy1123/usque` 与 `sing-box v1.14+`，全部代理出口与检测仅走本地回环 SOCKS5，不修改宿主机路由表或 DNS，不影响 Tailscale 等其他网卡。
- **开箱即用 Web 管理控制台 & `warpctl`**：单二进制内嵌 Vue 3 管理面板，支持运行总览、实时日志、候选池管理、入站二维码与 Clash/URI 聚合订阅。

## 一键部署

### 通用一键安装（推荐，支持 IPv4 / 双栈 / 纯 IPv6，root 用户直接执行）

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Jk-z-Box/warp-chain-linux/main/scripts/install.sh)
```

### 纯 IPv6 VPS 镜像兜底安装（当直连 `raw.githubusercontent.com` 受限时）

```bash
bash <(curl -fsSL https://v6.gh-proxy.org/https://raw.githubusercontent.com/Jk-z-Box/warp-chain-linux/main/scripts/install.sh) --mirror https://v6.gh-proxy.org
```

### 中国大陆 VPS 镜像加速安装

```bash
bash <(curl -fsSL https://ghfast.top/https://raw.githubusercontent.com/Jk-z-Box/warp-chain-linux/main/scripts/install.sh) --mirror https://ghfast.top
```

> 若在非 root 账户下运行，请先执行 `sudo -i` 或使用 `sudo bash -c '...'`。安装过程支持交互设置镜像源、Web 端口、管理员账号密码、CLI 密码、IP 协议栈、传输偏好（`auto`/`wg`/`masque`/`h3`/`h2`）、NAT 外部地址、默认 VMess 入站端口以及 BBR/UDP 缓冲区优化。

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
