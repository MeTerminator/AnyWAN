package net.anywan.node;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

public final class MainActivity extends Activity {
    private static final int INK = 0xff152f2e, MUTED = 0xff4e6866;
    private static final int TEAL = 0xff006958, BLUE = 0xff145982, LIGHT = 0xfff2f5f4, WHITE = 0xffffffff;
    private static final int EDGE = 0xffccd9d7, RED = 0xffad3728;
    private final Handler main = new Handler(Looper.getMainLooper());
    private TextView kindBadge, headline, desc, caption, endpointMeta, noticeView, speedText, totalText, footerHint;
    private ImageButton userButton;
    private EditText name, gateway, token;
    private Button primary, secondary;
    private LinearLayout banner, metricsBox, loginForm;
    private DeviceStore store;
    private boolean paired;
    private boolean starting;
    private boolean renderedPaired;
    private NodeService.Phase rendered;
    private boolean renderedSwitching;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        store = new DeviceStore(this);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        if (Build.VERSION.SDK_INT >= 35) {
            scroll.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets inset = insets.getInsets(WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setPadding(inset.left, inset.top, inset.right, inset.bottom);
                return WindowInsets.CONSUMED;
            });
        }
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        int inset = Math.max(dp(20), (getResources().getDisplayMetrics().widthPixels - dp(480)) / 2);
        column.setPadding(inset, dp(24), inset, dp(32));
        scroll.addView(column);
        setContentView(scroll);

        // Header bar: brand on left; "Android 节点" badge when unpaired, user icon when paired.
        LinearLayout brand = new LinearLayout(this);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        add(column, brand, 0);
        TextView title = label("AnyWAN", 24, INK, true);
        brand.addView(title, new LinearLayout.LayoutParams(0, -2, 1));

        kindBadge = label("Android 节点", 13, TEAL, true);
        kindBadge.setPadding(dp(11), dp(6), dp(11), dp(6));
        kindBadge.setBackground(box(0xffdcece7, 22, 0));
        brand.addView(kindBadge);

        userButton = new ImageButton(this);
        userButton.setImageResource(R.drawable.ic_user);
        userButton.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        userButton.setPadding(dp(9), dp(9), dp(9), dp(9));
        userButton.setBackground(rippleRound(0xffdcece7));
        userButton.setContentDescription("账号与设备设置");
        userButton.setOnClickListener(v -> openProfileDialog());
        LinearLayout.LayoutParams userLp = new LinearLayout.LayoutParams(dp(42), dp(42));
        brand.addView(userButton, userLp);

        // Top status banner
        banner = panel(0xff064d44);
        add(column, banner, 22);
        caption = label("●   未连接", 13, 0xffa6e6ce, true);
        add(banner, caption, 0);
        headline = label("", 26, WHITE, true);
        add(banner, headline, 12);
        endpointMeta = label("", 13, 0xcce0f5ed, false);
        endpointMeta.setVisibility(View.GONE);
        add(banner, endpointMeta, 4);
        desc = label("", 14, 0xffe0f5ed, false);
        desc.setMinLines(2);
        add(banner, desc, 6);

        metricsBox = new LinearLayout(this);
        metricsBox.setOrientation(LinearLayout.VERTICAL);
        metricsBox.setPadding(dp(14), dp(12), dp(14), dp(12));
        metricsBox.setBackground(box(0x28ffffff, 14, 0));
        metricsBox.setVisibility(View.GONE);
        speedText = label("↓ 0 B/s    ↑ 0 B/s", 18, WHITE, true);
        speedText.setFontFeatureSettings("tnum");
        add(metricsBox, speedText, 0);
        totalText = label("本次转发流量：0 B", 12, 0xd8eef9f5, false);
        totalText.setFontFeatureSettings("tnum");
        add(metricsBox, totalText, 4);
        add(banner, metricsBox, 14);

        noticeView = label("", 13, RED, true);
        noticeView.setPadding(dp(14), dp(10), dp(14), dp(10));
        noticeView.setBackground(box(0xfffdebe9, 12, 0xffebc1bc));
        noticeView.setVisibility(View.GONE);
        add(column, noticeView, 12);

        // Unpaired login/pairing form
        loginForm = panel(WHITE);
        add(column, loginForm, 18);
        name = field(loginForm, 101, "设备名", "例如  备用手机", InputType.TYPE_CLASS_TEXT, 0);
        gateway = field(loginForm, 102, "OpenWrt 地址", "192.168.1.1",
            InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI, 16);
        token = field(loginForm, 103, "配对凭据", "粘贴后台生成的凭据",
            InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD, 16);
        token.setSaveEnabled(false);
        token.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        add(loginForm, label("在路由器的 AnyWAN 后台获取。凭据加密保存在本机，配对后不可查看或编辑。", 13, MUTED, false), 9);

        primary = button("配对并连接", WHITE, TEAL);
        primary.setOnClickListener(v -> onPrimary());
        add(column, primary, 20);

        secondary = button("断开连接", MUTED, 0xffe2eae8);
        secondary.setOnClickListener(v -> stopService(new Intent(this, NodeService.class)));
        secondary.setVisibility(View.GONE);
        add(column, secondary, 10);

        footerHint = label("连接后默认不会接管网络。本机只能切换到「本机出网」或「宽带」，无法切换其他设备。", 13, MUTED, false);
        add(column, footerHint, 14);

        // Initialize state without ever placing a stored credential back into the UI.
        paired = store.isPaired();
        renderedPaired = !paired; // force full layout refresh on first update()
        fillLoginDefaults();
        update();
    }

    private void fillLoginDefaults() {
        NodeForm profile = store.readProfile();
        name.setText(profile.name);
        gateway.setText(profile.gateway);
        token.setText("");
    }

    private void refreshEndpointMeta() {
        if (!paired) {
            endpointMeta.setVisibility(View.GONE);
            return;
        }
        NodeForm profile = store.readProfile();
        String meta = profile.name + "  ·  " + profile.gateway;
        if (!meta.contentEquals(endpointMeta.getText())) endpointMeta.setText(meta);
        endpointMeta.setVisibility(View.VISIBLE);
    }

    private void openProfileDialog() {
        if (!paired) return;
        boolean busy = NodeService.busy();
        NodeForm profile = store.readProfile();

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(22), dp(12), dp(22), dp(4));

        TextView note = label(
            busy ? "已配对 · 凭据已加密保存，不可查看或编辑。\n请先断开当前连接，再修改配置或清除配对。"
                 : "已配对 · 凭据已加密保存，不可查看或编辑。",
            13, busy ? RED : MUTED, false);
        add(box, note, 0);

        EditText editName = field(box, 201, "设备名", "例如  备用手机", InputType.TYPE_CLASS_TEXT, 14);
        editName.setText(profile.name);
        EditText editGateway = field(box, 202, "OpenWrt 地址", "192.168.1.1",
            InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI, 14);
        editGateway.setText(profile.gateway);

        editName.setEnabled(!busy);
        editGateway.setEnabled(!busy);
        if (busy) {
            editName.setTextColor(MUTED);
            editGateway.setTextColor(MUTED);
        }

        AlertDialog.Builder builder = new AlertDialog.Builder(this)
            .setTitle("设备设置")
            .setView(box)
            .setNegativeButton("取消", null);

        if (!busy) {
            builder.setPositiveButton("保存", null);
            builder.setNeutralButton("清除配对", (dialog, which) -> confirmClear());
        }

        AlertDialog dialog = builder.create();
        dialog.show();

        if (!busy) {
            Button saveBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            saveBtn.setTextColor(TEAL);
            saveBtn.setOnClickListener(v -> {
                NodeForm candidate = new NodeForm(editName.getText().toString(), editGateway.getText().toString(), "");
                if (invalid(editName, candidate.nameError()) || invalid(editGateway, candidate.gatewayError())) {
                    return;
                }
                try {
                    store.updateProfile(candidate.name, candidate.gateway);
                    refreshEndpointMeta();
                    dialog.dismiss();
                    toast("已保存设备设置");
                } catch (Exception ex) {
                    toast("无法读取旧凭据，请清除配对后重新配对。");
                }
            });
            Button clearBtn = dialog.getButton(AlertDialog.BUTTON_NEUTRAL);
            clearBtn.setTextColor(RED);
        }
    }

    private void confirmClear() {
        new AlertDialog.Builder(this)
            .setTitle("清除本机配对信息？")
            .setMessage("清除后需要重新填写配对凭据。要撤销此节点的授权，请在 OpenWrt 后台处理。")
            .setNegativeButton("取消", null)
            .setPositiveButton("清除", (dialog, which) -> clear())
            .show();
    }

    private void clear() {
        try {
            store.clear();
            NodeService.reset();
            paired = false;
            fillLoginDefaults();
            update();
        } catch (Exception e) {
            toast("无法清除安全存储，请在系统设置中清除应用数据。");
        }
    }

    private void onPrimary() {
        if (!paired) {
            NodeForm f = new NodeForm(name.getText().toString(), gateway.getText().toString(),
                    token.getText().toString());
            if (invalid(name, f.nameError()) || invalid(gateway, f.gatewayError())
                    || invalid(token, f.credentialError())) return;
            try {
                store.save(f);
                // Immediately wipe plaintext credential from the EditText and switch to paired view.
                token.setText("");
                paired = true;
                update();
                ensureNotificationThenLaunch();
            } catch (Exception ex) {
                toast("无法保存凭据，请检查系统权限。");
            }
            return;
        }

        NodeService.Phase phase = NodeService.phase;
        if (phase == NodeService.Phase.CONNECTING) {
            stopService(new Intent(this, NodeService.class));
            return;
        }
        if (phase == NodeService.Phase.STANDBY) {
            sendAction(NodeService.USE_SELF);
            return;
        }
        if (phase == NodeService.Phase.FORWARDING) {
            sendAction(NodeService.USE_WAN);
            return;
        }
        ensureNotificationThenLaunch();
    }

    private void ensureNotificationThenLaunch() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
                && !getPreferences(MODE_PRIVATE).getBoolean("askedNotification", false)) {
            getPreferences(MODE_PRIVATE).edit().putBoolean("askedNotification", true).apply();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 2);
            return;
        }
        launch();
    }

    private void sendAction(String action) {
        try {
            startForegroundService(new Intent(this, NodeService.class).setAction(action));
            update();
        } catch (Exception ex) {
            toast("无法发送切换指令，请重试。");
        }
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        // Android allows starting a foreground service after notification permission denial.
        if (request == 2 && paired && !NodeService.busy()) launch();
    }

    private void launch() {
        try {
            startForegroundService(new Intent(this, NodeService.class));
            starting = true;
            primary.setEnabled(false);
            main.postDelayed(() -> { starting = false; update(); }, 250);
        } catch (Exception ex) {
            toast("无法启动服务，请检查系统权限。");
        }
    }

    private boolean invalid(EditText field, String message) {
        if (message == null) return false;
        field.requestFocus();
        field.setError(message);
        return true;
    }

    private final Runnable render = new Runnable() {
        @Override public void run() {
            update();
            main.postDelayed(this, 1000);
        }
    };
    @Override protected void onResume() {
        super.onResume();
        NodeService.listener = this::update;
        render.run();
    }
    @Override protected void onPause() {
        NodeService.listener = null;
        main.removeCallbacks(render);
        super.onPause();
    }

    private void update() {
        NodeService.Phase phase = NodeService.phase;
        boolean sw = NodeService.switching;

        if (!paired) {
            String loginDetail = "请输入 OpenWrt 后台生成的配对凭据完成首次绑定。";
            if (!loginDetail.contentEquals(desc.getText())) desc.setText(loginDetail);
            noticeView.setVisibility(View.GONE);
            metricsBox.setVisibility(View.GONE);
            endpointMeta.setVisibility(View.GONE);
            primary.setEnabled(!starting);
            if (renderedPaired == paired && rendered == phase && renderedSwitching == sw) return;
            renderedPaired = false;
            rendered = phase;
            renderedSwitching = sw;

            kindBadge.setVisibility(View.VISIBLE);
            userButton.setVisibility(View.GONE);
            loginForm.setVisibility(View.VISIBLE);
            secondary.setVisibility(View.GONE);

            banner.setBackground(box(0xff284644, 20, 0));
            caption.setTextColor(0xffb9d6d3);
            caption.setText("●   未配对");
            headline.setText("配对路由器");
            primary.setText("配对并连接");
            primary.setBackground(ripple(TEAL));
            footerHint.setText("首次启用需要 Root 授权。配对后可点击右上角用户图标修改设备名、网关地址或清除配对。");
            return;
        }

        if (!NodeService.detail.contentEquals(desc.getText())) desc.setText(NodeService.detail);
        if (NodeService.notice.isEmpty()) {
            noticeView.setVisibility(View.GONE);
        } else {
            if (!NodeService.notice.contentEquals(noticeView.getText())) noticeView.setText(NodeService.notice);
            noticeView.setVisibility(View.VISIBLE);
        }
        primary.setEnabled(!starting && !sw);
        boolean showMetrics = phase == NodeService.Phase.STANDBY || phase == NodeService.Phase.FORWARDING;
        metricsBox.setVisibility(showMetrics ? View.VISIBLE : View.GONE);
        if (showMetrics) {
            String spd = "↓ " + NodeForm.formatSpeed(NodeService.downBps)
                + "    ↑ " + NodeForm.formatSpeed(NodeService.upBps);
            String tot = "本次转发流量：" + NodeForm.formatBytes(NodeService.downTotal + NodeService.upTotal)
                + "（下行 " + NodeForm.formatBytes(NodeService.downTotal)
                + " · 上行 " + NodeForm.formatBytes(NodeService.upTotal) + "）";
            if (!spd.contentEquals(speedText.getText())) speedText.setText(spd);
            if (!tot.contentEquals(totalText.getText())) totalText.setText(tot);
        }
        refreshEndpointMeta();
        if (renderedPaired == paired && rendered == phase && renderedSwitching == sw) return;
        renderedPaired = true;
        rendered = phase;
        renderedSwitching = sw;

        kindBadge.setVisibility(View.GONE);
        userButton.setVisibility(View.VISIBLE);
        loginForm.setVisibility(View.GONE);

        boolean error = phase == NodeService.Phase.ERROR;
        boolean forwarding = phase == NodeService.Phase.FORWARDING;
        boolean standby = phase == NodeService.Phase.STANDBY;
        boolean connecting = phase == NodeService.Phase.CONNECTING;

        int bg = error ? 0xff852f25 : forwarding ? 0xff064d44 : standby ? 0xff16445f : 0xff284644;
        banner.setBackground(box(bg, 20, 0));
        caption.setTextColor(error ? 0xffffd4c9 : forwarding ? 0xffa6e6ce : standby ? 0xffbce0fb : 0xffb9d6d3);
        caption.setText(forwarding ? "●   正在转发"
            : standby ? "●   已连接 · 待命"
            : connecting ? "●   正在连接"
            : error ? "●   连接异常" : "●   未连接");
        headline.setText(forwarding ? "本机流量出网中"
            : standby ? "已连接路由器"
            : connecting ? "正在建立隧道"
            : error ? "出口不可用" : "尚未连接路由器");

        if (sw) {
            primary.setText("正在切换…");
        } else if (forwarding) {
            primary.setText("切回宽带（保持连接）");
            primary.setBackground(ripple(BLUE));
        } else if (standby) {
            primary.setText("切换到本机流量出网");
            primary.setBackground(ripple(TEAL));
        } else if (connecting) {
            primary.setText("取消连接");
            primary.setBackground(ripple(RED));
        } else if (error) {
            primary.setText("重新连接");
            primary.setBackground(ripple(TEAL));
        } else {
            primary.setText("连接路由器");
            primary.setBackground(ripple(TEAL));
        }

        secondary.setVisibility((standby || forwarding) ? View.VISIBLE : View.GONE);
        secondary.setText(forwarding ? "停止并断开" : "断开连接");
        footerHint.setText("连接后默认不会接管网络。本机只能切换到「本机出网」或「宽带」，无法切换其他设备。");
    }

    private LinearLayout panel(int color) {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(box(color, 20, 0));
        panel.setPadding(dp(20), dp(19), dp(20), dp(19));
        return panel;
    }

    private EditText field(LinearLayout parent, int id, String text, String hint, int type, int margin) {
        TextView label = label(text, 14, INK, true);
        label.setLabelFor(id);
        add(parent, label, margin);
        EditText field = new EditText(this);
        field.setId(id);
        field.setHint(hint);
        field.setHintTextColor(0xff657976);
        field.setTextSize(16);
        field.setSingleLine(true);
        field.setInputType(type);
        field.setPadding(dp(12), dp(10), dp(12), dp(10));
        field.setMinHeight(dp(50));
        field.setBackground(box(WHITE, 11, EDGE));
        field.setOnFocusChangeListener((v, on) -> v.setBackground(box(WHITE, 11, on ? TEAL : EDGE)));
        add(parent, field, 7);
        return field;
    }

    private TextView label(String title, int sp, int color, boolean bold) {
        TextView v = new TextView(this);
        v.setText(title);
        v.setTextColor(color);
        v.setTextSize(sp);
        v.setLineSpacing(0, 1.13f);
        if (bold) v.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return v;
    }

    private Button button(String label, int textColor, int background) {
        Button b = new Button(this);
        b.setText(label);
        b.setMinHeight(dp(54));
        b.setBackground(ripple(background));
        b.setTextColor(textColor);
        b.setTextSize(16);
        b.setElevation(0);
        b.setStateListAnimator(null);
        return b;
    }

    private RippleDrawable ripple(int fill) {
        return new RippleDrawable(ColorStateList.valueOf(0x26000000), box(fill, 14, 0), null);
    }

    private RippleDrawable rippleRound(int fill) {
        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        circle.setColor(fill);
        return new RippleDrawable(ColorStateList.valueOf(0x26000000), circle, null);
    }

    private GradientDrawable box(int color, int radius, int border) {
        GradientDrawable shape = new GradientDrawable();
        shape.setCornerRadius(dp(radius));
        shape.setColor(color);
        if (border != 0) shape.setStroke(dp(1), border);
        return shape;
    }

    private void add(LinearLayout parent, View v, int gap) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(gap);
        parent.addView(v, lp);
    }

    private int dp(int pixels) { return Math.round(pixels * getResources().getDisplayMetrics().density); }
    private void toast(String message) { Toast.makeText(this, message, Toast.LENGTH_LONG).show(); }
}
