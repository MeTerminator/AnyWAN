# OpenWrt 插件

单包目标为 OpenWrt 25.12.x 的 x86_64 固件。包内包含 LuCI、rpcd 接口、procd 服务和静态 Go 网关。使用 OpenWrt 自带的 LuCI、rpcd、jsonfilter、fw4、nftables 和内核 TUN。若固件缺少 `kmod-tun`，需要匹配当前内核 ABI 的系统模块。无需独立 WireGuard 服务或命令行工具。

## 入口与权限

- 菜单位置为「服务 → AnyWAN」。启动后使用路由器 WAN。点击「配对设备」获取单设备凭据，设备需在 5 分钟内首次注册，并自填名称。凭据以后还会用于该设备重新连接，需保密。配对请使用可信 HTTPS 管理会话。
- 网关每 5 秒刷新一次设备列表。名称、局域网地址、虚拟接口和设备标识用于区分设备。只有通过检查的在线设备才会显示「切换至此」。切换需路由器管理员确认。切回路由器 WAN 后可以移除对应设备。
- 读取权限只允许查询状态。切换、生成凭据、撤销和修改固定 WAN 代理需要写权限。LuCI 经由 rpcd 调用本机 Unix 套接字。
- 默认配置位于 `/etc/anywan/config.json`（示例为 `192.168.1.0/24` 网络），运行前需核对实际地址和接口名。设备密钥和配对记录保存在 `/etc/anywan/state.json`，仅 root 可读。系统备份可能包含密钥，请妥善保管。构建脚本拒绝将设备状态打包。

## 离线构建

在项目根目录交叉编译核心，再使用带有 `mkpkg` 的 Linux apk-tools 3.x 在隔离的构建环境中打包。编译宿主机可与目标设备使用不同架构。下面的命令不执行任何部署操作。

```sh
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o dist/anywan-linux-amd64 ./cmd/anywan
fakeroot ./openwrt/build-apk.sh
```

脚本也支持以 root 身份在 Linux 构建容器内直接运行。设置 `APK=/path/to/apk.static` 可以使用独立打包器，设置 `VERSION` 可覆盖默认版本（如 `VERSION=0.2.2-r1`）。结果写入 `dist/luci-app-anywan-<VERSION>.apk`。这是未签名的 OpenWrt APK，仅供本地验证，和 Android 安装包格式不同。SHA-256 校验用于核对文件完整性，不提供发布者身份验证。

## 测试

`tests/luci.mjs` 用本地 Chromium 和模拟的 LuCI 接口覆盖桌面与手机宽度、配对、切换、取消、撤销、只读模式和设备名称转义。开发环境需准备 Node.js、playwright-core 和 Chromium，运行插件无需这些依赖。

```sh
CHROME=/path/to/chromium node openwrt/tests/luci.mjs
```

在隔离的 OpenWrt 25.12.6 RAM 虚拟机中可分别使用 `apk verify --allow-untrusted`、`apk adbdump` 和 `apk add --simulate` 校验打包格式和依赖关系。模拟依赖解析不代表真实安装。另可在隔离实验环境中用 `ubus -v list anywan` 和 `ubus call anywan status` 检查 rpcd 桥接。

## 服务生命周期

插件包含启停脚本，实际安装后会启用并启动网关，重载 rpcd 并刷新 LuCI 菜单缓存。更新前会停止服务，更新后恢复原启用状态。卸载时会停止服务并撤销自动启动。运行时生成的身份文件不会随包自动删除。
