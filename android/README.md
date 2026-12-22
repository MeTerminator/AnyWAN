# AnyWAN Node · Android

这台设备只负责提供蜂窝出口。点击「提供出口」会注册设备，家庭网络的默认线路保持原状。请在 OpenWrt 的 AnyWAN 页面按设备名选择线路。「停止提供」会撤下本机，不会主动指定替代线路。

## 运行条件

- ARM64 手机，Android 8.1 或以上，具有可授权的 `su`。系统需要允许 Root 进程使用 TUN、Netlink、接口转发和系统 `iptables`。应用已经包含 Go 核心与 WireGuard 引擎，无需独立 WireGuard 客户端。
- Wi-Fi 接入主路由所在局域网，手机允许 Wi-Fi 与移动数据同时在线。当前使用 IPv4，要求蜂窝出口有可用的 IPv4 默认路由。仅有 IPv6、依赖特定厂商 CLAT 转换的网络未验证。
- 安装包当前供开发验证。ROM 对 Root、SELinux、后台进程和移动网络的限制可能导致启动失败，不能仅凭 APK 编译成功判断兼容。

## 设备端操作

1. 在 OpenWrt 后台为该节点生成单独的配对凭据。凭据包含认证密钥和证书指纹，应私下传递。
2. 填写容易识别的设备名，例如「备用手机」。使用 1 至 32 个可见字符。填写路由器的内网 IPv4 地址，粘贴凭据。
3. 点击「提供出口」，按系统提示允许 Root 和操作通知。状态显示「出口已就绪」后，可在路由器后台选择设备。
4. 离开前可点击「停止提供」，或使用常驻通知里的停止操作。Wi-Fi 或蜂窝接口断开、变化时，前台服务会请求核心退出。再次提供需要手动开启。

应用用 Android Keystore 中的 AES 密钥加密保存凭据。应用不会向子进程命令行、通知或日志写入凭据，使用 stdin 发送配置。清除本机配对信息不会撤销路由器上的授权，设备丢失后请在路由器后台撤销。

## 本地构建和测试

需要 Go、JDK 21、Android SDK Platform 35、Build Tools 36.0.0、Bash、Python 3 和 zip。设置 `ANDROID_HOME` 指向 SDK，或在 macOS 使用默认位置。可用 `BUILD_TOOLS` 覆盖版本。不需要 Gradle 或连接手机。

从项目根目录执行以下命令。

```sh
mkdir -p dist
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -buildmode=pie -ldflags='-s -w' -o dist/libanywan.so ./cmd/anywan
./android/test.sh
./android/build.sh
```

输出文件为 `dist/AnyWAN-android-arm64.apk`。构建时检查 ARM64 ELF、Android linker 和段对齐，编译 Java 与资源，打包内置核心，并验证 APK 签名。脚本默认生成临时开发签名密钥，构建后即丢弃，因此不同构建不能互相覆盖升级。需要连续升级时应从首次安装起指定自己的单密钥签名文件，设置环境变量 `ANYWAN_KEYSTORE`（绝对路径）和 `ANYWAN_PASS`（库和密钥密码相同），并在工程外保管。

离线测试覆盖名称、地址、凭据格式、同网段检查，以及真实的本地子进程收发、退出和取消。测试不接触真实手机，不覆盖 Root 授权或设备运行时的网络切换。
