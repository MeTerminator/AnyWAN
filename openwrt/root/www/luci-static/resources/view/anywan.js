'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

function endpoint(method, params) {
    return rpc.declare({object: 'anywan', method, params: params || [], raise: true});
}

const status = endpoint('status');
const pair = endpoint('pair');
const selectExit = endpoint('switch', ['id']);
const revoke = endpoint('revoke', ['id']);
const saveProxy = endpoint('proxy', ['enabled', 'port', 'allow_all', 'clients', 'wan_dns']);

// LuCI interprets a lone string as HTML. Only append text nodes for RPC data.
function text(tag, style, value) {
    return E(tag, {class: style}, [String(value)]);
}
function button(label, action, style, disabled) {
    const btn = E('button', {class: 'aw-button ' + style, type: 'button', click: action}, [label]);
    btn.disabled = !!disabled;
    return btn;
}
function check(result) {
    if (!result || typeof result !== 'object') throw new Error('服务未响应');
    if (result.error) throw new Error(result.error);
    return result;
}
function icon(name) {
    const d = {
        box: 'M3 11h18v8H3z M7 15h1 M11 15h1 M6 11V5 M18 11V5',
        node: 'M8 2h8a2 2 0 012 2v16a2 2 0 01-2 2H8a2 2 0 01-2-2V4a2 2 0 012-2z M11 18h2',
        link: 'M10 8l3-3a4.25 4.25 0 016 6l-3 3 M14 16l-3 3a4.25 4.25 0 01-6-6l3-3 M9 15l6-6'
    };
    return E('span', {class: 'aw-icon', 'aria-hidden': 'true'},
        '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="' + d[name] + '"/></svg>');
}

function openPair(result, gateway) {
    if (!result.credential || !result.expires) throw new Error('配对凭据为空');
    const token = E('textarea', {readonly: 'readonly', rows: '4', autocomplete: 'off',
        spellcheck: 'false', 'aria-label': '配对凭据'});
    token.value = result.credential;
    const tip = text('div', 'aw-sub', '请妥善保管凭据，仅供一台设备使用。');
    const copy = button('复制凭据', async () => {
        try {
            await navigator.clipboard.writeText(token.value);
            tip.textContent = '已复制，请在设备端粘贴。';
        } catch (_) {
            token.focus();
            token.select();
            tip.textContent = '已选中凭据，请手动复制。';
        }
    }, 'aw-primary');
    function dismiss() {
        token.value = '';
        ui.hideModal();
    }
    ui.showModal('配对新设备', E('div', {class: 'aw-dialog'}, [
        text('p', '', '在设备端填写设备名，网关填 ' + gateway + '，再粘贴下方凭据。'),
        text('p', '', '请在 ' + new Date(result.expires * 1000).toLocaleTimeString() +
            ' 前首次注册。上线后还需在此页手动切换出口。'),
        token, tip,
        E('div', {class: 'right aw-actions'}, [button('关闭', dismiss, ''), copy])
    ]));
    // LuCI may dismiss dialogs with Escape or outside this component.
    const overlay = document.getElementById('modal_overlay');
    const observer = new MutationObserver(() => {
        if (!token.isConnected || !document.body.classList.contains('modal-overlay-active')) {
            token.value = '';
            observer.disconnect();
        }
    });
    observer.observe(document.body, {attributes: true, attributeFilter: ['class']});
    if (overlay) observer.observe(overlay, {childList: true, subtree: true});
}

function confirmChange(title, message, label, css, act) {
    ui.showModal(title, E('div', {class: 'aw-dialog'}, [
        text('p', '', message),
        E('div', {class: 'right aw-actions'}, [
            button('取消', () => ui.hideModal(), ''),
            button(label, () => { ui.hideModal(); act(); }, css)
        ])
    ]));
}

function splitList(raw) {
    return String(raw || '').split(/[\s,;，；]+/).map(s => s.trim()).filter(Boolean);
}

function openProxyModal(cfg, gateway, onSave) {
    const enabled = E('input', {type: 'checkbox'});
    enabled.checked = !!cfg.enabled;
    const port = E('input', {type: 'number', min: '1024', max: '65535', step: '1', class: 'aw-input'});
    port.value = String(cfg.port > 0 ? cfg.port : 1080);
    const allowAll = E('input', {type: 'checkbox'});
    allowAll.checked = !!cfg.allow_all;
    const clients = E('textarea', {rows: '3', spellcheck: 'false', placeholder: '每行一个 IPv4 地址，例如\n192.168.1.10'});
    clients.value = (cfg.clients || []).join('\n');
    const dns = E('textarea', {rows: '2', spellcheck: 'false', placeholder: '例如 223.5.5.5:53'});
    dns.value = (cfg.wan_dns || []).join('\n');
    const errBox = text('div', 'aw-sub aw-err', '');

    function syncDisabled() {
        const on = enabled.checked;
        port.disabled = !on;
        allowAll.disabled = !on;
        clients.disabled = !on || allowAll.checked;
    }
    enabled.addEventListener('change', syncDisabled);
    allowAll.addEventListener('change', syncDisabled);
    syncDisabled();

    const saveBtn = button('保存并生效', () => {
        const p = parseInt(port.value, 10);
        if (enabled.checked && (!Number.isInteger(p) || p < 1024 || p > 65535)) {
            errBox.textContent = '端口范围必须为 1024–65535。';
            return;
        }
        const clientList = splitList(clients.value);
        if (enabled.checked && !allowAll.checked && clientList.length === 0) {
            errBox.textContent = '未开启「允许全部 LAN 设备」时，请至少填写一个白名单 IP。';
            return;
        }
        const dnsList = splitList(dns.value);
        if (enabled.checked && dnsList.length === 0) {
            errBox.textContent = '请至少填写一个 WAN DNS 服务器。';
            return;
        }
        ui.hideModal();
        onSave({
            enabled: enabled.checked,
            port: Number.isInteger(p) && p > 0 ? p : 1080,
            allow_all: allowAll.checked,
            clients: clientList,
            wan_dns: dnsList
        });
    }, 'aw-primary');

    ui.showModal('固定 WAN 代理设置', E('div', {class: 'aw-dialog aw-proxy-form'}, [
        text('p', 'aw-sub', '监听在 ' + gateway + '，绑定 PPPoE 宽带出口且不会回退到手机流量。保存后即时生效，不断开已连接的设备。'),
        E('label', {class: 'aw-check'}, [enabled, text('span', '', '启用固定 WAN 代理')]),
        E('label', {class: 'aw-field'}, [text('span', '', '监听端口（HTTP / CONNECT / SOCKS5）'), port]),
        E('label', {class: 'aw-check'}, [allowAll, text('span', '', '允许局域网所有设备访问')]),
        E('label', {class: 'aw-field'}, [text('span', '', '允许访问的设备 IP（白名单）'), clients]),
        E('label', {class: 'aw-field'}, [text('span', '', 'WAN DNS 服务器（默认端口 53）'), dns]),
        errBox,
        E('div', {class: 'right aw-actions'}, [button('取消', () => ui.hideModal(), ''), saveBtn])
    ]));
}

return view.extend({
    handleSave: null,
    handleSaveApply: null,
    handleReset: null,

    render() {
        const canWrite = !!L.hasViewPermission();
        let busy = false;
        let revision = 0;
        let last = '';
        const warning = text('div', 'aw-warning', '');
        warning.setAttribute('role', 'alert');
        const panel = E('div', {class: 'aw-panel'}, [text('p', '', '正在读取出口状态…')]);
        const clock = text('span', 'aw-sub', '');
        const app = E('div', {class: 'aw'}, [
            E('link', {rel: 'stylesheet', href: L.resource('anywan.css')}),
            E('div', {class: 'aw-title'}, [text('h2', '', 'AnyWAN'), clock]),
            warning, panel
        ]);

        function report(err) {
            warning.textContent = err.message || '请求失败，请检查网关服务。';
        }

        async function run(action, done) {
            if (busy || !canWrite) return;
            busy = true;
            ++revision;
            panel.inert = true;
            panel.setAttribute('aria-busy', 'true');
            warning.textContent = '';
            try {
                done(check(await action()));
            } catch (err) {
                report(err);
            } finally {
                panel.inert = false;
                panel.removeAttribute('aria-busy');
                busy = false;
            }
        }

        function draw(data) {
            if (!data.active) throw new Error('缺少出口状态，请检查 AnyWAN 服务。');
            const nodes = data.nodes || [];
            const native = {id: 'wan', name: '路由器 WAN'};
            const exits = [native].concat(nodes);
            const active = exits.find(item => item.id === data.active);
            if (!active) throw new Error('当前出口状态不一致，正在重新读取。');
            clock.textContent = '更新于 ' + new Date().toLocaleTimeString();
            // Skip changes to heartbeat timestamps of online nodes. This also
            // keeps focused buttons/keyboard navigation stable during polling.
            const pcfg = data.proxy_config || {
                enabled: !!data.proxy,
                port: data.proxy ? parseInt(String(data.proxy).split(':').pop(), 10) || 1080 : 1080,
                allow_all: false,
                clients: [],
                wan_dns: []
            };
            const contentKey = JSON.stringify([data.active, data.notice, data.proxy, pcfg, data.gateway,
                nodes.map(n => [n.id, n.name, n.online, n.ip, n.iface, !n.online && !n.ip && n.last_seen])]);
            if (last === contentKey) return;
            last = contentKey;

            function row(item) {
                const wan = item.id === 'wan';
                const chosen = item.id === active.id;
                const offline = !wan && !item.online;
                const detail = wan ? 'OpenWrt 原生出口' :
                    [item.ip, item.iface, item.id].filter(Boolean).join('  ·  ');
                const info = [
                    text('strong', 'aw-name', item.name),
                    text('div', 'aw-sub', detail)
                ];
                if (offline && !item.ip && item.last_seen)
                    info.push(text('div', 'aw-sub', '最后在线 ' + new Date(item.last_seen * 1000).toLocaleString()));
                const buttons = [];
                if (!chosen && canWrite && !offline) {
                    buttons.push(button('切换至此', () => confirmChange('切换默认出口',
                        '将默认出口从「' + active.name + '」切换至「' + item.name + '」？部分连接可能需要重连，固定 WAN 代理保持不变。',
                        '确认切换', 'aw-primary', () => run(() => selectExit(item.id), draw)), 'aw-select'));
                }
                if (!wan && !chosen && canWrite) {
                    buttons.push(button('移除', () => confirmChange('撤销设备授权',
                        '移除「' + item.name + '」并撤销其凭据？如需再次接入，请重新配对。',
                        '确认移除', 'aw-danger', () => run(() => revoke(item.id), draw)), 'aw-remove'));
                }
                return E('div', {class: 'aw-row' + (chosen ? ' aw-chosen' : '')}, [
                    icon(wan ? 'box' : 'node'),
                    E('div', {class: 'aw-detail'}, info),
                    text('span', 'aw-status ' + (chosen ? 'aw-on' : offline ? 'aw-off' : ''),
                        chosen ? '使用中' : offline ? (item.ip ? '待连通' : '离线') : wan ? '本机' : '在线'),
                    E('div', {class: 'aw-actions'}, buttons)
                ]);
            }

            const header = [text('h3', '', '可用出口与已配对设备')];
            if (canWrite) header.push(button('＋ 配对设备', () =>
                run(pair, result => openPair(result, data.gateway)), 'aw-primary'));
            const sections = [
                E('div', {class: 'aw-hero'}, [
                    E('div', {class: 'aw-detail'}, [
                        text('div', 'aw-label', '当前默认出口'),
                        text('strong', 'aw-current', active.name),
                        text('div', 'aw-caption', active.id === 'wan' ? '通过 OpenWrt 自带的 WAN 上网' :
                            '虚拟出口   ·   ' + [active.ip, active.iface].filter(Boolean).join('   ·   '))
                    ]),
                    E('div', {class: 'aw-total'}, [
                        text('strong', '', nodes.filter(n => n.online).length + ' / ' + nodes.length),
                        text('div', 'aw-caption', '在线设备 / 已配对')
                    ])
                ])
            ];
            if (data.notice) sections.push(text('div', 'aw-notice', data.notice));
            if (!canWrite) sections.push(text('div', 'aw-notice', '只读模式，切换出口需要管理权限。'));
            sections.push(E('div', {class: 'aw-head'}, header));
            sections.push(E('div', {class: 'aw-list'}, exits.map(row)));
            sections.push(text('p', 'aw-sub', nodes.length ?
                '设备上线后不会自动接管网络。可在路由器后台或已配对设备端切至本机/恢复 WAN；设备掉线时自动恢复 WAN。' :
                '尚未配对设备。设备注册时需填写名称，上线后可在此手动切换。'));
            const proxyDesc = !pcfg.enabled
                ? '已停用。点击右侧「设置」可重新启用并调整端口与访问范围。'
                : (pcfg.allow_all
                    ? '允许全部 LAN 设备使用'
                    : '白名单：' + ((pcfg.clients && pcfg.clients.length) ? pcfg.clients.join('、') : '未设置'));
            const proxyTail = [text('code', '', pcfg.enabled && data.proxy ? data.proxy : '已停用')];
            if (canWrite) {
                proxyTail.push(button('设置', () =>
                    openProxyModal(pcfg, data.gateway, next =>
                        run(() => saveProxy(next.enabled, next.port, next.allow_all, next.clients, next.wan_dns), draw)), ''));
            }
            sections.push(E('div', {class: 'aw-proxy'}, [
                icon('link'),
                E('div', {class: 'aw-detail'}, [
                    text('strong', 'aw-name', '固定 WAN 代理'),
                    text('div', 'aw-sub', proxyDesc)
                ]),
                E('div', {class: 'aw-actions aw-proxy-tail'}, proxyTail)
            ]));
            panel.replaceChildren(...sections);
        }

        async function refresh() {
            if (busy) return;
            const sequence = ++revision;
            try {
                const result = check(await status());
                if (sequence !== revision) return;
                draw(result);
                panel.inert = false;
                if (panel.hasAttribute('data-stale')) {
                    panel.removeAttribute('data-stale');
                    warning.textContent = '';
                }
            } catch (err) {
                if (sequence !== revision) return;
                panel.setAttribute('data-stale', '1');
                panel.inert = true;
                report(err);
            }
        }

        poll.add(refresh, 5);
        return refresh().then(() => app);
    }
});
