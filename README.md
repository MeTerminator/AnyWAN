# AnyWAN 0.2.2 · OpenWrt 局域网动态多出口系统

AnyWAN 让局域网内任意具备独立互联网出口的设备（如连接家庭 Wi-Fi 的 Root Android 手机、Linux 主机等），在**无需开启热点、无需 USB 共享、无需额外安装 WireGuard / Mihomo / 代理软件**的前提下，随时作为 OpenWrt 路由器的动态互联网出口。

主路由始终是整个局域网唯一的默认网关，客户端无需任何网络配置，支持真实目标 IP、原生 ICMP Ping、TCP/UDP 转发，以及**DNS 自动跟随当前出口**和**可配置的固定 WAN 代理**。

[后台预览](docs/LuCI.png) · [手机浏览器预览](docs/LuCI-mobile.png) · [验证记录](docs/verification.md) · [路由细节](internal/policy/README.md)

## 核心特性（v0.2.2）

- **单包无外置依赖**：Go 核心内置用户态 `wireguard-go`，OpenWrt 与 Android 端均各自只需安装一个包（仍需系统提供 TUN / Netlink / 防火墙基础能力）。
- **两态分离与受限自切**：设备「连接路由器（待命）」与「正在转发家庭流量」彻底分离。设备上线默认不接管网络；**OpenWrt 后台**可管理所有出口，**已配对设备端**仅允许在「本机」与「路由器 WAN」之间切换，无法切换至其他局域网设备。
- **DNS 自动跟随出口**：内置本地 UDP/TCP DNS 转发器（默认 `127.0.0.1:5354` / `[::1]:5354`）。切到节点后通过 `nftables` `dns_out` 拦截 `dnsmasq` 上游查询，经当前活动隧道和节点上报的 IPv4 DNS 解析，每次切换自动发送 `SIGHUP` 清空旧缓存。
- **切换打断旧长连接**：WAN ↔ 节点切换时对残留的旧转发连接返回本地 `TCP RST` / `ICMP unreachable` / `ICMPv6 no-route`，让客户端立即重连到新出口，同时保留固定 WAN 代理、公网入站 DNAT 回包和出口设备自身流量。
- **可热配置的固定 WAN 代理**：内置 HTTP / CONNECT / SOCKS5(TCP) 正向代理，绑定 WAN 出口且断线不回退节点。可在 LuCI 页面直接**设置启用开关、监听端口、允许全部 LAN 设备 / IP 白名单、WAN DNS**，保存即时生效并原子写入 `/etc/anywan/config.json`，不会断开已连接设备。
- **防火墙重载自动修复**：检测到 `fw4 reload` 等导致的规则丢失时，优先自动重装规则（`policy.Repair`），仅修复失败才回退 WAN。
- **Android 节点体验完善**：
  - 首次启动自动读取系统设备名作为默认名称（支持手动修改）；
  - 实时显示下行/上行转发速率与本次累计转发流量（App 首页与常驻通知栏）；
  - 支持 IPv6-only + CLAT（464XLAT）蜂窝网络（通过 `RouteInfo` 检测 `v4-*`）并自动上报蜂窝 IPv4 DNS；
  - 网络微波动/接口切换时自动重连，内置 `WakeLock` / `WifiLock` 保活；
  - 独立命令通道发送切换指令，通知栏与界面按钮均支持秒切。

## 使用流程

1. 在 OpenWrt 的「服务 → AnyWAN」点击「配对设备」。每台设备使用各自的凭据（包含网关证书公钥指纹与固定 API Key），首次注册有效期 5 分钟，之后用于该设备重连与本机/WAN 切换。管理页面应使用可信 HTTPS，凭据不要公开。
2. 在 Android App 中确认自动填入的设备名（限 1–32 个可见字符，不能重名或冒用「路由器 WAN」），填写网关 IPv4 地址并粘贴配对凭据，点击「连接路由器」。Linux 节点通过配置文件提供相同信息。
3. 路由器为设备分配稳定编号和临时隧道接口（如 `aw1`）。设备进入「待命」态后，可在 **OpenWrt 后台**或**该设备 App / 通知栏**随时切换到本机出网或切回宽带（保持连接）。
4. 设备断开、失联或连续两次探测失败时，网关自动回退 WAN。移除设备会立即撤销其凭据。
5. 如需让特定应用（例如 OpenList 的指定 WebDAV 存储）始终走宽带出口，可在 LuCI 的「固定 WAN 代理 → 设置」中配置端口和白名单，再在应用中填写 `http://<网关IP>:<端口>` 并关闭代理失败直连回退。

## 默认配置与流量范围

默认配置文件位于 `/etc/anywan/config.json`（模板见 [config.json](openwrt/root/etc/anywan/config.json)），安装前请确认接口名、网段和端口符合实际环境：

| 项目 | 初始值和行为 |
|---|---|
| 管理入口 | 本机 Unix socket（`/var/run/anywan.sock`），LuCI 写权限控制切换、配对、撤销与代理设置 |
| 注册/控制接口 | `<gateway>` TCP `48443`，TLS 1.3，配对凭据固定 SPKI 公钥指纹 |
| 节点数据 | `br-lan` 上 UDP `51901–51932`，按设备分配 `10.231.X.0/30`，MTU `1360` |
| DNS 转发器 | `127.0.0.1:5354` / `[::1]:5354`（UDP + TCP），随当前活动出口切换上游 |
| 固定代理 | 默认 `<gateway>` TCP `1080`，HTTP / CONNECT / SOCKS5 TCP 共用，可在 LuCI 热修改 |
| 连通性检测 | 每 4 秒从对应虚拟接口探测配置的 IPv4:port（默认 `223.5.5.5:443`、`1.1.1.1:443`），每 3 秒心跳，租约 16 秒 |

当前隧道承载 IPv4。切换到节点时会拒绝 LAN 新建的公网 IPv6 正向连接，让双栈应用回落 IPv4，避免继续经由 WAN 绕行；路由器本机服务与公网入站回包不受影响。

## Linux 节点示例

节点需要具备独立的 IPv4 上行接口及其默认路由，以 root 权限运行，配置文件权限建议设为 `0600`：

```json
{
  "name": "Linux 备用宽带",
  "gateway": "192.168.1.1",
  "credential": "<从 LuCI 复制的单设备凭据>",
  "lan": "eth0",
  "uplink": "wwan0",
  "dns": ["223.5.5.5:53"]
}
```

运行 `anywan-linux-amd64 node -config /path/to/node.json`（前台运行，SIGTERM / Ctrl+C 自动撤下本机）。

## 开发与构建

环境：Go 1.25.4、JDK 11+、Android SDK Platform 35 / Build Tools 36.0.0、`apk-tools` 3.x（Linux 容器/fakeroot 用于打包 OpenWrt APK）。

```sh
go vet ./...
go test -race ./...
./build.sh
./android/test.sh
./android/build.sh
```

打包细节见 [OpenWrt](openwrt/README.md) 和 [Android](android/README.md)。Go 核心内置[第三方许可](cmd/anywan/THIRD_PARTY.txt)，可通过 `anywan licenses` 查看。

更多验证记录见 [docs/verification.md](docs/verification.md)。
