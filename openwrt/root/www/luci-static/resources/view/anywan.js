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

// LuCI treats a lone string passed to E() as raw HTML. Always wrap RPC data in an array.
function text(tag, attrs, value) {
    return E(tag, attrs || {}, [String(value)]);
}

function button(label, action, cls, disabled) {
    const btn = E('button', {
        class: 'btn cbi-button ' + (cls || 'cbi-button-neutral'),
        type: 'button',
        click: action
    }, [label]);
    btn.disabled = !!disabled;
    return btn;
}

function check(result) {
    if (!result || typeof result !== 'object')
        throw new Error('服务未响应');
    if (result.error)
        throw new Error(result.error);
    return result;
}

function splitList(raw) {
    return String(raw || '').split(/[\s,;，；]+/).map(s => s.trim()).filter(Boolean);
}

function statusBadge(chosen, wan, offline, pending) {
    if (chosen)
        return text('span', {class: 'label success'}, '使用中');
    if (offline)
        return text('span', {class: 'label ' + (pending ? 'warning' : 'notice')}, pending ? '待连通' : '离线');
    return text('span', {class: 'label'}, wan ? '原生出口' : '在线');
}

function openPairModal(result, gateway) {
    if (!result.credential || !result.expires)
        throw new Error('配对凭据为空');
    const token = E('textarea', {
        class: 'cbi-input-textarea aw-mono',
        readonly: 'readonly',
        rows: '4',
        autocomplete: 'off',
        spellcheck: 'false',
        'aria-label': '配对凭据'
    });
    token.value = result.credential;
    const tip = text('div', {class: 'cbi-value-description'}, '请妥善保管凭据，仅供一台设备使用。');
    const copy = button('复制凭据', async () => {
        try {
            await navigator.clipboard.writeText(token.value);
            tip.textContent = '已复制，请在设备端粘贴。';
        } catch (_) {
            token.focus();
            token.select();
            tip.textContent = '已选中凭据，请手动复制。';
        }
    }, 'cbi-button-action');

    function dismiss() {
        token.value = '';
        ui.hideModal();
    }

    ui.showModal('配对新设备', [
        E('p', {}, ['在设备端确认设备名，网关地址填写 ', E('code', {}, [String(gateway)]), '，并粘贴下方凭据。']),
        E('p', {}, ['请在 ', E('strong', {}, [new Date(result.expires * 1000).toLocaleTimeString()]), ' 前完成首次注册；注册后可在后台或该设备端切换至本机 / 路由器 WAN。']),
        token,
        tip,
        E('div', {class: 'right'}, [
            button('关闭', dismiss, 'cbi-button-neutral'),
            ' ',
            copy
        ])
    ]);

    const overlay = document.getElementById('modal_overlay');
    const observer = new MutationObserver(() => {
        if (!token.isConnected || !document.body.classList.contains('modal-overlay-active')) {
            token.value = '';
            observer.disconnect();
        }
    });
    observer.observe(document.body, {attributes: true, attributeFilter: ['class']});
    if (overlay)
        observer.observe(overlay, {childList: true, subtree: true});
}

function confirmModal(title, message, label, btnClass, action) {
    ui.showModal(title, [
        text('p', {}, message),
        E('div', {class: 'right'}, [
            button('取消', () => ui.hideModal(), 'cbi-button-neutral'),
            ' ',
            button(label, () => { ui.hideModal(); action(); }, btnClass)
        ])
    ]);
}

function cbiRow(title, field, desc) {
    const body = [field];
    if (desc)
        body.push(text('div', {class: 'cbi-value-description'}, desc));
    return E('div', {class: 'cbi-value'}, [
        text('label', {class: 'cbi-value-title'}, title),
        E('div', {class: 'cbi-value-field'}, body)
    ]);
}

return view.extend({
    handleSave: null,
    handleSaveApply: null,
    handleReset: null,

    render() {
        const canWrite = !!L.hasViewPermission();
        let busy = false;
        let revision = 0;
        let lastKey = '';
        let proxyDirty = false;
        let serverProxy = null;

        const errBanner = E('div', {class: 'alert-message warning aw-hidden', role: 'alert'});
        const noticeBanner = E('div', {class: 'alert-message notice aw-hidden'});
        const roBanner = canWrite ? null : E('div', {class: 'alert-message notice'}, ['当前为只读权限，切换出口、配对设备与修改代理需要管理权限。']);

        const statusBody = E('table', {class: 'table'}, [
            E('tr', {class: 'tr'}, [E('td', {class: 'td left'}, ['正在读取状态…'])])
        ]);
        const exitsTable = E('table', {class: 'table cbi-section-table'}, [
            E('tr', {class: 'tr'}, [E('td', {class: 'td left'}, ['正在读取出口列表…'])])
        ]);

        const statusSection = E('div', {class: 'cbi-section'}, [
            text('h3', {}, '运行状态'),
            statusBody
        ]);

        const exitsSectionChildren = [
            text('h3', {}, '可用出口与已配对设备'),
            text('div', {class: 'cbi-section-descr'}, '设备上线后默认保持待命，不会自动接管网络。可在路由器后台或已配对设备端切至本机 / 恢复 WAN；设备掉线时自动恢复 WAN。'),
            exitsTable
        ];
        if (canWrite) {
            exitsSectionChildren.push(E('div', {class: 'cbi-section-create'}, [
                button('配对新设备', () => run(pair, res => openPairModal(res, currentGateway)), 'cbi-button-add')
            ]));
        }
        const exitsSection = E('div', {class: 'cbi-section'}, exitsSectionChildren);

        // Fixed WAN proxy section lives outside the polled tables so user input is never clobbered.
        const proxyEnabled = E('input', {type: 'checkbox', id: 'aw-proxy-enabled'});
        const proxyPort = E('input', {type: 'number', min: '1024', max: '65535', step: '1', class: 'cbi-input-text', id: 'aw-proxy-port'});
        const proxyAllowAll = E('input', {type: 'checkbox', id: 'aw-proxy-allow-all'});
        const proxyClients = E('textarea', {
            class: 'cbi-input-textarea',
            rows: '3',
            spellcheck: 'false',
            id: 'aw-proxy-clients',
            placeholder: '每行一个 IPv4 地址，例如\n192.168.1.10'
        });
        const proxyDNS = E('textarea', {
            class: 'cbi-input-textarea',
            rows: '2',
            spellcheck: 'false',
            id: 'aw-proxy-dns',
            placeholder: '例如 223.5.5.5:53\n1.1.1.1:53'
        });
        const proxyMsg = E('div', {class: 'alert-message warning aw-form-error aw-hidden', role: 'alert'});
        const proxyDescr = text('div', {class: 'cbi-section-descr'}, '内置 HTTP / CONNECT / SOCKS5(TCP) 正向代理，强制绑定 WAN 出口且断线不回退节点；保存后即时生效，不断开已连接设备。');

        function showErr(err) {
            const msg = (err && err.message) ? err.message : '请求失败，请检查 AnyWAN 服务状态。';
            errBanner.textContent = msg;
            errBanner.classList.remove('aw-hidden');
        }

        function clearErr() {
            errBanner.textContent = '';
            errBanner.classList.add('aw-hidden');
        }

        function setProxyErr(msg) {
            if (!msg) {
                proxyMsg.textContent = '';
                proxyMsg.classList.add('aw-hidden');
                return;
            }
            proxyMsg.textContent = msg;
            proxyMsg.classList.remove('aw-hidden');
        }

        function syncProxyDisabled() {
            const on = canWrite && proxyEnabled.checked;
            proxyEnabled.disabled = !canWrite;
            proxyPort.disabled = !on;
            proxyAllowAll.disabled = !on;
            proxyClients.disabled = !on || proxyAllowAll.checked;
            proxyDNS.disabled = !canWrite;
        }

        function fillProxyForm(cfg) {
            proxyEnabled.checked = !!cfg.enabled;
            proxyPort.value = String(cfg.port > 0 ? cfg.port : 1080);
            proxyAllowAll.checked = !!cfg.allow_all;
            proxyClients.value = (cfg.clients || []).join('\n');
            proxyDNS.value = (cfg.wan_dns || []).join('\n');
            proxyDirty = false;
            setProxyErr('');
            syncProxyDisabled();
        }

        function markDirty() {
            proxyDirty = true;
            setProxyErr('');
            syncProxyDisabled();
        }

        [proxyEnabled, proxyAllowAll].forEach(el => el.addEventListener('change', markDirty));
        [proxyPort, proxyClients, proxyDNS].forEach(el => el.addEventListener('input', markDirty));

        const proxySectionChildren = [
            text('h3', {}, '固定 WAN 代理'),
            proxyDescr,
            E('div', {class: 'cbi-section-node'}, [
                cbiRow('启用', E('div', {class: 'cbi-checkbox'}, [proxyEnabled])),
                cbiRow('监听端口', proxyPort, '同时支持 HTTP、CONNECT 与 SOCKS5(TCP)，范围 1024–65535。'),
                cbiRow('允许全部 LAN 设备', E('div', {class: 'cbi-checkbox'}, [proxyAllowAll]), '开启后局域网网段内所有设备均可使用此代理。'),
                cbiRow('允许访问的设备 IP', proxyClients, '未开启「允许全部 LAN 设备」时生效，每行或用逗号分隔。'),
                cbiRow('WAN DNS 服务器', proxyDNS, '供代理及 WAN 默认解析使用，未写端口时自动补全 :53。')
            ]),
            proxyMsg
        ];

        if (canWrite) {
            const resetBtn = button('重置', () => {
                if (serverProxy)
                    fillProxyForm(serverProxy);
            }, 'cbi-button-reset');
            const saveBtn = button('保存并生效', () => {
                const port = parseInt(proxyPort.value, 10);
                if (proxyEnabled.checked && (!Number.isInteger(port) || port < 1024 || port > 65535)) {
                    setProxyErr('监听端口必须为 1024–65535 的整数。');
                    return;
                }
                const clients = splitList(proxyClients.value);
                if (proxyEnabled.checked && !proxyAllowAll.checked && clients.length === 0) {
                    setProxyErr('未开启「允许全部 LAN 设备」时，请至少填写一个白名单 IP。');
                    return;
                }
                const dns = splitList(proxyDNS.value);
                if (proxyEnabled.checked && dns.length === 0) {
                    setProxyErr('请至少填写一个 WAN DNS 服务器。');
                    return;
                }
                setProxyErr('');
                run(() => saveProxy(
                    proxyEnabled.checked,
                    Number.isInteger(port) && port > 0 ? port : 1080,
                    proxyAllowAll.checked,
                    clients,
                    dns
                ), data => {
                    proxyDirty = false;
                    draw(data);
                });
            }, 'cbi-button-save');
            proxySectionChildren.push(E('div', {class: 'aw-section-actions'}, [resetBtn, saveBtn]));
        }
        const proxySection = E('div', {class: 'cbi-section'}, proxySectionChildren);
        syncProxyDisabled();

        const mapChildren = [
            text('h2', {}, 'AnyWAN'),
            text('div', {class: 'cbi-map-descr'}, '局域网动态多出口管理：将已配对设备作为 OpenWrt 的动态互联网出口，并保留原生 WAN 与固定 WAN 代理。'),
            errBanner,
            noticeBanner
        ];
        if (roBanner)
            mapChildren.push(roBanner);
        mapChildren.push(statusSection, exitsSection, proxySection);

        const app = E('div', {class: 'cbi-map aw', id: 'map'}, [
            E('link', {rel: 'stylesheet', href: L.resource('anywan.css')}),
            ...mapChildren
        ]);

        let currentGateway = '';

        function setBusy(on) {
            busy = on;
            if (on) {
                statusSection.classList.add('aw-busy');
                exitsSection.classList.add('aw-busy');
                proxySection.classList.add('aw-busy');
                app.setAttribute('aria-busy', 'true');
            } else {
                statusSection.classList.remove('aw-busy');
                exitsSection.classList.remove('aw-busy');
                proxySection.classList.remove('aw-busy');
                app.removeAttribute('aria-busy');
            }
        }

        async function run(action, done) {
            if (busy || !canWrite)
                return;
            setBusy(true);
            ++revision;
            clearErr();
            try {
                done(check(await action()));
            } catch (err) {
                showErr(err);
            } finally {
                setBusy(false);
            }
        }

        function draw(data) {
            if (!data.active)
                throw new Error('缺少出口状态，请检查 AnyWAN 服务。');
            const nodes = data.nodes || [];
            const native = {id: 'wan', name: '路由器 WAN'};
            const exits = [native].concat(nodes);
            const active = exits.find(item => item.id === data.active);
            if (!active)
                throw new Error('当前出口状态不一致，正在重新读取。');

            currentGateway = data.gateway || '';
            const pcfg = data.proxy_config || {
                enabled: !!data.proxy,
                port: data.proxy ? parseInt(String(data.proxy).split(':').pop(), 10) || 1080 : 1080,
                allow_all: false,
                clients: [],
                wan_dns: []
            };
            serverProxy = pcfg;
            if (!proxyDirty)
                fillProxyForm(pcfg);

            if (data.notice) {
                noticeBanner.textContent = data.notice;
                noticeBanner.classList.remove('aw-hidden');
            } else {
                noticeBanner.textContent = '';
                noticeBanner.classList.add('aw-hidden');
            }

            const key = JSON.stringify([data.active, data.notice, data.proxy, pcfg, data.gateway,
                nodes.map(n => [n.id, n.name, n.online, n.ipv6, n.ip, n.iface, !n.online && !n.ip && n.last_seen])]);
            const updatedAt = new Date().toLocaleTimeString();

            const activeLabel = active.id === 'wan'
                ? '路由器 WAN'
                : active.name + (active.iface ? '（' + active.iface + '）' : '');
            const proxySummary = !pcfg.enabled
                ? '已停用'
                : (data.proxy || (currentGateway + ':' + pcfg.port)) + '（' + (
                    pcfg.allow_all ? '允许全部 LAN 设备' :
                    '白名单：' + ((pcfg.clients && pcfg.clients.length) ? pcfg.clients.join(', ') : '未设置')
                ) + '）';

            statusBody.replaceChildren(
                E('tr', {class: 'tr'}, [
                    text('td', {class: 'td left', width: '33%'}, '当前默认出口'),
                    E('td', {class: 'td left'}, [text('strong', {'data-anywan-active': '1'}, activeLabel)])
                ]),
                E('tr', {class: 'tr'}, [
                    text('td', {class: 'td left', width: '33%'}, '在线设备 / 已配对'),
                    text('td', {class: 'td left'}, nodes.filter(n => n.online).length + ' / ' + nodes.length)
                ]),
                E('tr', {class: 'tr'}, [
                    text('td', {class: 'td left', width: '33%'}, '固定 WAN 代理'),
                    text('td', {class: 'td left'}, proxySummary)
                ]),
                E('tr', {class: 'tr'}, [
                    text('td', {class: 'td left', width: '33%'}, '网关地址'),
                    text('td', {class: 'td left'}, currentGateway || '-')
                ]),
                E('tr', {class: 'tr'}, [
                    text('td', {class: 'td left', width: '33%'}, '上次更新'),
                    text('td', {class: 'td left'}, updatedAt)
                ])
            );

            if (lastKey === key)
                return;
            lastKey = key;

            const rows = [
                E('tr', {class: 'tr table-titles'}, [
                    text('th', {class: 'th'}, '出口名称'),
                    text('th', {class: 'th'}, '地址与接口'),
                    text('th', {class: 'th'}, '协议栈'),
                    text('th', {class: 'th'}, '状态'),
                    text('th', {class: 'th right'}, '操作')
                ])
            ];

            exits.forEach(item => {
                const wan = item.id === 'wan';
                const chosen = item.id === active.id;
                const offline = !wan && !item.online;
                const pending = offline && !!item.ip;
                const nameNode = [text('strong', {}, item.name)];
                if (!wan && offline && !item.ip && item.last_seen) {
                    nameNode.push(E('div', {class: 'cbi-value-description'}, [
                        '最后在线：' + new Date(item.last_seen * 1000).toLocaleString()
                    ]));
                }
                const addrText = wan
                    ? 'OpenWrt 原生出口'
                    : ([item.ip, item.iface, item.id].filter(Boolean).join(' / ') || '-');
                const stackText = wan
                    ? '双栈'
                    : (item.online ? (item.ipv6 ? 'IPv4 + IPv6' : '仅 IPv4') : '-');

                const btns = [];
                if (!chosen && canWrite && !offline) {
                    btns.push(button('切换至此', () => confirmModal(
                        '切换默认出口',
                        '将默认出口从「' + active.name + '」切换至「' + item.name + '」？旧长连接将被重置以切换到新出口，固定 WAN 代理保持不变。',
                        '确认切换',
                        'cbi-button-apply',
                        () => run(() => selectExit(item.id), draw)
                    ), 'cbi-button-apply'));
                }
                if (!wan && !chosen && canWrite) {
                    if (btns.length)
                        btns.push(' ');
                    btns.push(button('移除', () => confirmModal(
                        '撤销设备授权',
                        '移除「' + item.name + '」并撤销其凭据？如需再次接入，请重新配对。',
                        '确认移除',
                        'cbi-button-remove',
                        () => run(() => revoke(item.id), draw)
                    ), 'cbi-button-remove'));
                }

                rows.push(E('tr', {class: 'tr cbi-rowstyle-' + (chosen ? '1' : '2')}, [
                    E('td', {class: 'td left', 'data-title': '出口名称'}, nameNode),
                    text('td', {class: 'td left', 'data-title': '地址与接口'}, addrText),
                    text('td', {class: 'td left', 'data-title': '协议栈'}, stackText),
                    E('td', {class: 'td left', 'data-title': '状态'}, [statusBadge(chosen, wan, offline, pending)]),
                    E('td', {class: 'td right aw-actions-cell', 'data-title': '操作'}, btns.length ? btns : ['-'])
                ]));
            });

            exitsTable.replaceChildren(...rows);
        }

        async function refresh() {
            if (busy)
                return;
            const seq = ++revision;
            try {
                const result = check(await status());
                if (seq !== revision)
                    return;
                draw(result);
                if (app.hasAttribute('data-stale')) {
                    app.removeAttribute('data-stale');
                    clearErr();
                }
            } catch (err) {
                if (seq !== revision)
                    return;
                app.setAttribute('data-stale', '1');
                showErr(err);
            }
        }

        poll.add(refresh, 5);
        return refresh().then(() => app);
    }
});
