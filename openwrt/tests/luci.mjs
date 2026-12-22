// Local browser tests, no connection to a router. Uses only mocked LuCI bindings.
import { readFileSync } from 'node:fs';
import { strict as assert } from 'node:assert';
import { chromium } from 'playwright-core';

const source = path => readFileSync(new URL('../root/' + path, import.meta.url), 'utf8');
const view = source('www/luci-static/resources/view/anywan.js');
const css = source('www/luci-static/resources/anywan.css');
const acl = JSON.parse(source('usr/share/rpcd/acl.d/luci-app-anywan.json'))['luci-app-anywan'];
assert.deepEqual(acl.read.ubus.anywan, ['status']);
assert.deepEqual(acl.write.ubus.anywan.sort(), ['pair', 'proxy', 'revoke', 'switch']);
const browser = await chromium.launch({executablePath: process.env.CHROME, headless: true});
try {
    const page = await browser.newPage({viewport:{width:950,height:800}});
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.setDefaultTimeout(3000);
    await page.setContent('<style>body{font-family:sans-serif;padding:18px}</style><main></main><div id="modal_overlay"></div>');
    await page.addStyleTag({content:css});
    await page.evaluate(async code => {
        const rpc = { declare(opts) {
            return async (...args) => {
                if (opts.method === 'status') return structuredClone(window.wan);
                window.calls.push([opts.method, args.length <= 1 ? args[0] : args]);
                if (opts.method === 'pair') return {credential:'TEST-ONLY',expires:Date.now()/1000+300};
                if (opts.method === 'switch') window.wan.active = args[0];
                if (opts.method === 'revoke') window.wan.nodes = window.wan.nodes.filter(n => n.id !== args[0]);
                if (opts.method === 'proxy') {
                    window.wan.proxy_config = {
                        enabled: args[0], port: args[1], allow_all: args[2], clients: args[3], wan_dns: args[4]
                    };
                    window.wan.proxy = args[0] ? window.wan.gateway + ':' + args[1] : '';
                }
                return structuredClone(window.wan);
            };
        }};
        window.wan = {
            gateway:'192.168.1.1',
            active:'wan',
            nodes:[],
            proxy:'192.168.1.1:1080',
            proxy_config:{enabled:true,port:1080,allow_all:false,clients:['192.168.1.10'],wan_dns:['223.5.5.5:53']},
            notice:''
        };
        window.calls = [];
        window.write = true;
        const E = (tag,attrs,children) => {
            const e = document.createElement(tag);
            for (const [key, value] of Object.entries(attrs || {})) {
                if (typeof value === 'function') e.addEventListener(key,value);
                else e.setAttribute(key,value);
            }
            if (typeof children === 'string') e.innerHTML = children;
            else if (children) e.append(...[children].flat());
            return e;
        };
        const dialog = document.getElementById('modal_overlay');
        const ui = {
            showModal(title, content) {
                dialog.replaceChildren(title, ...[content].flat());
                document.body.classList.add('modal-overlay-active');
            },
            hideModal() {
                dialog.replaceChildren();
                document.body.classList.remove('modal-overlay-active');
            }
        };
        const app = new Function('view','rpc','ui','poll','E','L',code)(
            {extend:v=>v}, rpc,ui,{add:fn=>window.refresh=fn},E,
            {hasViewPermission:()=>window.write,resource:()=>'data:text/css,'});
        window.render = async () => document.querySelector('main').replaceChildren(await app.render());
        await window.render();
    }, view);
    const get = sel=>page.locator(sel);
    const click = label => page.getByRole('button',{name:label,exact:true}).click();
    await click('配对新设备');
    assert.equal(await get('#modal_overlay textarea').inputValue(),'TEST-ONLY');
    await click('关闭');
    await page.evaluate(async () => {
        window.wan.nodes = [
            {name:'备用手机 · 5G',id:'n1-abcdef010203',ip:'192.168.1.100',online:true,ipv6:true,iface:'aw1'},
            {name:'Linux 备用宽带',id:'n2-deadbeefdead',last_seen:Date.now()/1000-60,online:false,ipv6:false,iface:'aw2'}
        ];
        await window.refresh();
    });
    assert.equal(await get('[data-anywan-active]').textContent(), '路由器 WAN');
    assert.equal(await get('.cbi-button-apply').count(), 1);
    await click('切换至此');
    await click('取消');
    assert.equal(await get('[data-anywan-active]').textContent(), '路由器 WAN');
    await click('切换至此');
    await click('确认切换');
    assert.equal(await get('[data-anywan-active]').textContent(), '备用手机 · 5G（aw1）');
    await page.setViewportSize({width:360,height:800});
    assert.ok(await page.evaluate(()=>document.body.scrollWidth<=360));
    await click('切换至此');
    await click('确认切换');
    await get('.cbi-button-remove').last().click();
    await click('确认移除');
    assert.equal(await get('[data-anywan-active]').textContent(), '路由器 WAN');
    // Inline proxy form edit & save
    await get('#aw-proxy-port').fill('1088');
    await get('#aw-proxy-allow-all').check();
    await click('保存并生效');
    assert.deepEqual(await page.evaluate(()=>window.calls),[
        ['pair',undefined],
        ['switch','n1-abcdef010203'],
        ['switch','wan'],
        ['revoke','n2-deadbeefdead'],
        ['proxy',[true,1088,true,['192.168.1.10'],['223.5.5.5:53']]]
    ]);
    await page.evaluate(async () => {
        window.wan.nodes[0].name = '<img src=x onerror=alert(1)>';
        window.write = false;
        await window.render();
    });
    assert.equal(await get('main img').count(),0);
    assert.equal(await get('main button').count(),0);
    assert.deepEqual(errors,[]);
    console.log('PASS LuCI native CBI desktop, mobile, pairing, cancel, selection, WAN, revoke, proxy save, ACL and untrusted strings');
} finally { await browser.close(); }
