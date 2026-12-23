package net.anywan.node;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;

import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;

/**
 * Maintains the node connection to OpenWrt. Supports two distinct states:
 * connected (STANDBY) and actively forwarding home traffic (FORWARDING).
 * Only self <-> WAN switching is exposed; other LAN exits cannot be selected.
 */
public final class NodeService extends Service {
    static final String STOP = "net.anywan.node.STOP";
    static final String USE_SELF = "net.anywan.node.USE_SELF";
    static final String USE_WAN = "net.anywan.node.USE_WAN";
    static final String CHANNEL = "node";
    static final int NOTICE = 17;

    // Foreground service and UI are in the same process. Read status on the main thread.
    enum Phase { IDLE, CONNECTING, STANDBY, FORWARDING, ERROR }
    static Phase phase = Phase.IDLE;
    static String activeExit = "wan";
    static String detail = "连接家里的 Wi-Fi 后，可向路由器提供本机流量。";
    static String notice = "";
    static boolean switching = false;
    static volatile long downBps = 0, upBps = 0, downTotal = 0, upTotal = 0;
    static volatile Runnable listener;
    private long lastNotifyStats = 0;

    private void notifyUi() {
        Runnable cb = listener;
        if (cb != null) main.post(cb);
    }

    static boolean busy() {
        return phase == Phase.CONNECTING || phase == Phase.STANDBY || phase == Phase.FORWARDING;
    }

    static void reset() {
        phase = Phase.IDLE;
        activeExit = "wan";
        detail = "连接家里的 Wi-Fi 后，可向路由器提供本机流量。";
        notice = "";
        switching = false;
        downBps = 0;
        upBps = 0;
        downTotal = 0;
        upTotal = 0;
    }

    // Do not let a second worker race the previous node's cleanup.
    // Switch commands ("use"/"wan") MUST run on a separate executor because
    // worker is blocked inside NodePipe.run() for the lifetime of the tunnel.
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();
    private static final ExecutorService cmdExecutor = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private NodePipe pipe;
    private ConnectivityManager cm;
    private PowerManager.WakeLock wakeLock;
    private WifiManager.WifiLock wifiLock;
    private NodeForm form;
    private boolean stopping, running, launched;
    private int generation = 0;
    private final Access wifi = new Access(true), cell = new Access(false);
    private final Runnable deadline = () -> fail(launched ?
        "注册超时，请检查 Root 授权、路由器地址和配对凭据。" :
        "等待网络超时，请确认 Wi-Fi 连接路由器且移动数据可用。");
    private final Runnable clearSwitch = () -> switching = false;

    @Override public IBinder onBind(Intent i) { return null; }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (intent == null || STOP.equals(action)) {
            finish();
            return START_NOT_STICKY;
        }
        if (USE_SELF.equals(action) || USE_WAN.equals(action)) {
            if (!running) {
                stopSelf();
                return START_NOT_STICKY;
            }
            try { startForeground(NOTICE, notice(detail)); } catch (Exception ignored) {}
            sendSwitch(USE_SELF.equals(action) ? "use" : "wan");
            return START_NOT_STICKY;
        }
        if (running || stopping) return START_NOT_STICKY;
        running = true;
        notice = "";
        switching = false;
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "出口状态", NotificationManager.IMPORTANCE_LOW));
        phase = Phase.CONNECTING;
        activeExit = "wan";
        detail = "正在检查 Wi-Fi 和移动网络…";
        startForeground(NOTICE, notice(detail));
        notifyUi();
        acquireLocks();
        try {
            form = new DeviceStore(this).read();
            if (!form.valid()) {
                fail("请重新填写设备名、路由器地址和配对凭据。");
                return START_NOT_STICKY;
            }
            cm = getSystemService(ConnectivityManager.class);
            cm.registerNetworkCallback(new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(), wifi, main);
            cm.requestNetwork(new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(), cell, main);
            main.postDelayed(deadline, 45_000);
        } catch (Exception e) {
            fail("无法读取配置或申请蜂窝网络，请检查设备权限。");
        }
        return START_NOT_STICKY;
    }

    private void sendSwitch(String cmd) {
        if (!running || stopping || pipe == null) return;
        if (phase != Phase.STANDBY && phase != Phase.FORWARDING) return;
        notice = "";
        switching = true;
        main.removeCallbacks(clearSwitch);
        main.postDelayed(clearSwitch, 8_000);
        final NodePipe target = pipe;
        cmdExecutor.execute(() -> {
            if (!target.send(cmd)) {
                main.post(() -> {
                    switching = false;
                    main.removeCallbacks(clearSwitch);
                    notice = "指令发送失败，请稍后重试。";
                    notifyUi();
                });
            }
        });
    }

    @SuppressWarnings("deprecation")
    private void acquireLocks() {
        try {
            PowerManager pm = getSystemService(PowerManager.class);
            if (pm != null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "anywan:node");
                wakeLock.setReferenceCounted(false);
                wakeLock.acquire();
            }
        } catch (Exception ignored) {}
        try {
            WifiManager wm = getApplicationContext().getSystemService(WifiManager.class);
            if (wm != null) {
                int mode = Build.VERSION.SDK_INT >= 29
                    ? WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                    : WifiManager.WIFI_MODE_FULL_HIGH_PERF;
                wifiLock = wm.createWifiLock(mode, "anywan:node");
                wifiLock.setReferenceCounted(false);
                wifiLock.acquire();
            }
        } catch (Exception ignored) {}
    }

    private void releaseLocks() {
        try {
            if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        } catch (Exception ignored) {}
        wakeLock = null;
        try {
            if (wifiLock != null && wifiLock.isHeld()) wifiLock.release();
        } catch (Exception ignored) {}
        wifiLock = null;
    }

    private Notification notice(String text) {
        PendingIntent view = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
            PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, NodeService.class).setAction(STOP),
            PendingIntent.FLAG_IMMUTABLE);
        String title = phase == Phase.FORWARDING ? "AnyWAN · 正在转发家庭流量"
            : phase == Phase.STANDBY ? "AnyWAN · 已连接（未转发）"
            : "AnyWAN · 正在连接";
        Notification.Builder b = new Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.status)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(view)
            .setOnlyAlertOnce(true)
            .setOngoing(true);
        if (phase == Phase.STANDBY) {
            PendingIntent useSelf = PendingIntent.getForegroundService(this, 2,
                new Intent(this, NodeService.class).setAction(USE_SELF), PendingIntent.FLAG_IMMUTABLE);
            b.addAction(new Notification.Action.Builder(null, "切到本机出网", useSelf).build());
            b.addAction(new Notification.Action.Builder(null, "断开", stop).build());
        } else if (phase == Phase.FORWARDING) {
            PendingIntent useWan = PendingIntent.getForegroundService(this, 3,
                new Intent(this, NodeService.class).setAction(USE_WAN), PendingIntent.FLAG_IMMUTABLE);
            b.addAction(new Notification.Action.Builder(null, "切回宽带", useWan).build());
            b.addAction(new Notification.Action.Builder(null, "断开", stop).build());
        } else {
            b.addAction(new Notification.Action.Builder(null, "取消", stop).build());
        }
        return b.build();
    }

    private void updateNotification(String text) {
        try {
            getSystemService(NotificationManager.class).notify(NOTICE, notice(text));
        } catch (Exception ignored) {}
    }

    static String resolveIPv4Interface(LinkProperties link) {
        if (link == null) return null;
        String base = link.getInterfaceName();
        if (base != null && !base.isEmpty() && hasIPv4(link)) {
            return base;
        }
        // On IPv6-only + CLAT (464XLAT) cellular networks, IPv4 routes point at a
        // stacked interface such as v4-rmnet_data*. Public RouteInfo exposes it.
        List<RouteInfo> routes = link.getRoutes();
        if (routes != null) {
            for (RouteInfo r : routes) {
                if (r == null || !r.isDefaultRoute()) continue;
                String iface = r.getInterface();
                if (iface != null && !iface.isEmpty()
                        && r.getDestination() != null
                        && r.getDestination().getAddress() instanceof Inet4Address) {
                    return iface;
                }
            }
        }
        for (LinkProperties sub : stackedLinks(link)) {
            String found = resolveIPv4Interface(sub);
            if (found != null) return found;
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static List<LinkProperties> stackedLinks(LinkProperties link) {
        try {
            Object v = link.getClass().getMethod("getStackedLinks").invoke(link);
            if (v instanceof List<?>) return (List<LinkProperties>) v;
        } catch (ReflectiveOperationException ignored) {}
        return Collections.emptyList();
    }

    private static boolean hasIPv4(LinkProperties link) {
        List<LinkAddress> addrs = link.getLinkAddresses();
        if (addrs == null) return false;
        for (LinkAddress addr : addrs) {
            if (addr.getAddress() instanceof Inet4Address) return true;
        }
        return false;
    }

    static List<String> resolveIPv4Dns(LinkProperties link) {
        Set<String> out = new LinkedHashSet<>();
        collectIPv4Dns(link, out);
        return new ArrayList<>(out);
    }

    private static void collectIPv4Dns(LinkProperties link, Set<String> out) {
        if (link == null) return;
        List<InetAddress> dns = link.getDnsServers();
        if (dns != null) {
            for (InetAddress addr : dns) {
                if (addr instanceof Inet4Address && !addr.isLoopbackAddress() && !addr.isAnyLocalAddress()) {
                    out.add(addr.getHostAddress() + ":53");
                    if (out.size() >= 4) return;
                }
            }
        }
        for (LinkProperties sub : stackedLinks(link)) {
            collectIPv4Dns(sub, out);
            if (out.size() >= 4) return;
        }
    }

    static String resolveIPv6Prefix(LinkProperties link) {
        if (link == null) return "";
        List<LinkAddress> addrs = link.getLinkAddresses();
        if (addrs == null) return "";
        for (LinkAddress addr : addrs) {
            InetAddress ia = addr.getAddress();
            if (!(ia instanceof Inet6Address)) continue;
            if (ia.isLoopbackAddress() || ia.isLinkLocalAddress() || ia.isSiteLocalAddress() || ia.isMulticastAddress()) continue;
            byte[] b = ia.getAddress();
            if ((b[0] & 0xfe) == 0xfc) continue; // ULA fd00::/7
            if (addr.getPrefixLength() > 64) continue;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 8; i += 2) {
                if (i > 0) sb.append(':');
                sb.append(String.format(java.util.Locale.US, "%x", ((b[i] & 0xff) << 8) | (b[i + 1] & 0xff)));
            }
            return sb.toString();
        }
        return "";
    }

    private final class Access extends ConnectivityManager.NetworkCallback {
        final boolean isWifi;
        Network selected;
        String iface;
        String iface6 = "";
        String ipv6Prefix = "";
        List<String> dns = new ArrayList<>();

        Access(boolean local) { this.isWifi = local; }

        @Override public void onLinkPropertiesChanged(Network net, LinkProperties link) {
            if (stopping || (selected != null && !selected.equals(net))) return;
            String name = isWifi ? link.getInterfaceName() : resolveIPv4Interface(link);
            String name6 = isWifi ? "" : (link.getInterfaceName() == null ? "" : link.getInterfaceName());
            String pfx6 = isWifi ? "" : resolveIPv6Prefix(link);
            boolean suitable = name != null && !name.isEmpty() && (!isWifi || onLan(link));
            List<String> resolvedDns = isWifi ? new ArrayList<>() : resolveIPv4Dns(link);
            if (selected != null) {
                boolean v6Changed = !isWifi && (!name6.equals(iface6) || !pfx6.equals(ipv6Prefix));
                if (!suitable || !name.equals(iface) || v6Changed) {
                    selected = suitable ? net : null;
                    iface = suitable ? name : null;
                    iface6 = suitable ? name6 : "";
                    ipv6Prefix = suitable ? pfx6 : "";
                    dns = resolvedDns;
                    reconnect("网络接口或 IPv6 前缀变化，正在自动重连…");
                    ready();
                } else if (!isWifi && !resolvedDns.isEmpty()) {
                    dns = resolvedDns;
                }
                return;
            }
            if (!suitable) return;
            selected = net;
            iface = name;
            iface6 = name6;
            ipv6Prefix = pfx6;
            dns = resolvedDns;
            ready();
        }

        @Override public void onLost(Network net) {
            if (stopping || !net.equals(selected)) return;
            selected = null;
            iface = null;
            iface6 = "";
            ipv6Prefix = "";
            dns = new ArrayList<>();
            reconnect((isWifi ? "Wi-Fi" : "移动网络") + " 暂时断开，等待恢复并重连…");
        }
    }

    private void reconnect(String message) {
        if (!running || stopping) return;
        generation++;
        launched = false;
        switching = false;
        main.removeCallbacks(clearSwitch);
        if (pipe != null) {
            pipe.close();
            pipe = null;
        }
        phase = Phase.CONNECTING;
        activeExit = "wan";
        downBps = 0;
        upBps = 0;
        downTotal = 0;
        upTotal = 0;
        detail = message;
        updateNotification(detail);
        notifyUi();
        main.removeCallbacks(deadline);
        main.postDelayed(deadline, 60_000);
    }

    private boolean onLan(LinkProperties link) {
        try {
            InetAddress router = InetAddress.getByName(form.gateway); // Already validated IPv4 literal.
            for (LinkAddress addr : link.getLinkAddresses()) {
                if (!(addr.getAddress() instanceof Inet4Address)) continue;
                if (addr.getAddress().equals(router)) continue;
                if (NodeForm.sameLan(addr.getAddress().getAddress(), router.getAddress(),
                        addr.getPrefixLength())) return true;
            }
        } catch (Exception ignored) {}
        return false;
    }

    private void ready() {
        if (launched || stopping || !running) return;
        if (cell.iface == null || wifi.iface == null) {
            detail = cell.iface == null ? "正在申请蜂窝 IPv4 网络…" : "等待与路由器同网段的 Wi-Fi…";
            updateNotification(detail);
            return;
        }
        launched = true;
        final int gen = ++generation;
        main.removeCallbacks(deadline);
        main.postDelayed(deadline, 60_000);
        detail = "等待 Root 授权和路由器确认…";
        updateNotification(detail);
        notifyUi();
        final String lan = wifi.iface, uplink = cell.iface, uplink6 = cell.iface6;
        final List<String> dnsList = new ArrayList<>(cell.dns);
        File binary = new File(getApplicationInfo().nativeLibraryDir, "libanywan.so");
        if (!binary.isFile()) {
            fail("未找到本机转发核心，请检查 ARM64 安装包。");
            return;
        }
        final NodePipe currentPipe = new NodePipe();
        pipe = currentPipe;
        worker.execute(() -> {
            try {
                JSONObject cfg = new JSONObject()
                    .put("name", form.name)
                    .put("gateway", form.gateway)
                    .put("credential", form.credential)
                    .put("lan", lan)
                    .put("uplink", uplink);
                if (uplink6 != null && !uplink6.isEmpty()) {
                    cfg.put("uplink6", uplink6);
                }
                if (!dnsList.isEmpty()) {
                    JSONArray arr = new JSONArray();
                    for (String s : dnsList) arr.put(s);
                    cfg.put("dns", arr);
                }
                currentPipe.run(NodePipe.root(binary.getAbsolutePath()), cfg.toString(),
                    output -> main.post(() -> {
                        if (gen == generation) event(output);
                    }));
                main.post(() -> {
                    if (gen == generation) fail("节点已退出，请检查 Root 授权、网络和路由器。");
                });
            } catch (Exception ex) {
                main.post(() -> {
                    if (gen == generation) fail("启动失败，请检查 Root 权限及设备内核兼容性。");
                });
            }
        });
    }

    private void event(String output) {
        if (stopping) return;
        try {
            JSONObject obj = new JSONObject(output);
            String state = obj.getString("state");
            if (state.equals("stats")) {
                downBps = Math.max(0L, obj.optLong("down_bps", 0L));
                upBps = Math.max(0L, obj.optLong("up_bps", 0L));
                downTotal = Math.max(0L, obj.optLong("down_total", 0L));
                upTotal = Math.max(0L, obj.optLong("up_total", 0L));
                long now = System.currentTimeMillis();
                if (phase == Phase.FORWARDING && now - lastNotifyStats >= 2000L) {
                    lastNotifyStats = now;
                    updateNotification("↓ " + NodeForm.formatSpeed(downBps) + "  ↑ "
                        + NodeForm.formatSpeed(upBps) + " · 已转发 "
                        + NodeForm.formatBytes(downTotal + upTotal));
                }
                notifyUi();
                return;
            }
            String exit = obj.optString("active_exit", "");
            if (!exit.isEmpty()) activeExit = exit;

            if (state.equals("notice")) {
                switching = false;
                main.removeCallbacks(clearSwitch);
                String msg = obj.optString("message", "");
                String[] secrets = form.credential.split("\\.");
                if (!msg.isEmpty() && !msg.contains(secrets[0]) && !msg.contains(secrets[1]) && msg.length() <= 160) {
                    notice = msg;
                } else {
                    notice = "切换失败，请稍后重试。";
                }
                notifyUi();
                return;
            }
            if (state.equals("error")) {
                String error = obj.optString("message", "");
                String[] secrets = form.credential.split("\\.");
                if (error.isEmpty() || error.contains(secrets[0]) || error.contains(secrets[1]) || error.length() > 180)
                    error = "请检查设备授权、隧道支持和配对凭据。";
                else if (error.contains("no usable IPv4 default route"))
                    error = "蜂窝网络没有可用的 IPv4 出口，请检查移动数据设置。";
                else if (error.contains("connection refused") || error.contains("timeout") ||
                        error.contains("deadline exceeded"))
                    error = "无法连接 AnyWAN，请确认路由器地址和后台服务。";
                fail(error);
            } else if (state.equals("forwarding")) {
                main.removeCallbacks(deadline);
                switching = false;
                main.removeCallbacks(clearSwitch);
                notice = "";
                activeExit = "self";
                if (phase == Phase.FORWARDING) return;
                phase = Phase.FORWARDING;
                detail = "家庭网络流量和 DNS 正在经由本机出网。";
                updateNotification(detail);
                notifyUi();
            } else if (state.equals("standby") || state.equals("online")) {
                main.removeCallbacks(deadline);
                switching = false;
                main.removeCallbacks(clearSwitch);
                notice = "";
                if (phase == Phase.STANDBY && exit.isEmpty()) return;
                phase = Phase.STANDBY;
                if ("other".equals(activeExit)) {
                    detail = "已连接，当前由局域网其他设备出网；可切换到本机或宽带。";
                } else {
                    detail = "已连接路由器，当前仍走宽带；点击下方按钮切到本机出网。";
                }
                updateNotification(detail);
                notifyUi();
            } else if (state.equals("starting")) {
                if (phase == Phase.FORWARDING || phase == Phase.STANDBY) {
                    main.postDelayed(deadline, 60_000);
                }
                phase = Phase.CONNECTING;
                String stage = obj.optString("message", "");
                detail = stage.equals("正在等待网关响应") ? "正在等待路由器响应…"
                    : stage.equals("接口已提供，等待网关连通性检测") ? "已提交出口，等待连通性检查…"
                    : "正在向路由器注册出口…";
                updateNotification(detail);
                notifyUi();
            }
        } catch (org.json.JSONException ignored) {}
    }

    private void fail(String message) {
        if (stopping) return;
        phase = Phase.ERROR;
        detail = message;
        notice = "";
        switching = false;
        downBps = 0;
        upBps = 0;
        finish();
    }

    private void finish() {
        if (stopping) return;
        stopping = true;
        running = false;
        generation++;
        main.removeCallbacks(deadline);
        main.removeCallbacks(clearSwitch);
        if (pipe != null) {
            pipe.close();
            pipe = null;
        }
        releaseLocks();
        if (cm != null) {
            for (Access request : new Access[]{wifi, cell}) {
                try { cm.unregisterNetworkCallback(request); }
                catch (RuntimeException ignored) { }
            }
        }
        if (phase != Phase.ERROR) reset();
        else { downBps = 0; upBps = 0; }
        notifyUi();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override public void onDestroy() {
        finish();
        super.onDestroy();
    }
}
