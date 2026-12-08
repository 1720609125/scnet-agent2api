// 短信 1016 定位：对照参考实现（RrOrange/magpie-scnet-auth）的请求头实测发码接口。
// 默认只发一次验证码到账号绑定手机号（用户正在尝试短信登录，属任务内操作）。
import fs from 'node:fs';
import path from 'node:path';
import { gunzipSync, inflateSync, brotliDecompressSync } from 'node:zlib';

const WEB = 'https://www.scnet.cn';
const cfg = JSON.parse(fs.readFileSync(path.join(process.env.APPDATA, 'scnet-client', 'config.json'), 'utf8'));
const token = cfg.accessToken;

function req(method, url, { headers = {}, body = null } = {}) {
  const res = fetch(url, { method, headers, body, redirect: 'manual' });
  return res.then(async (r) => {
    // undici fetch 已自动解压 gzip/deflate/br，直接读文本
    const buf = Buffer.from(await r.arrayBuffer());
    const text = buf.toString('utf8');
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { status: r.status, json, text, setCookie: r.headers.getSetCookie?.() || [] };
  });
}

const jar = new Map();
function feed(list) {
  for (const c of list || []) {
    const [pair] = c.split(';');
    const i = pair.indexOf('=');
    if (i > 0) jar.set(pair.slice(0, i).trim(), pair.trim());
  }
}
const cookieHeader = () => [...jar.values()].join('; ');

// 0. 用桌面 accessToken 重建会话 Cookie（与 probe-scnet 同口径）
const r0 = await req('POST', WEB + '/ac/api/auth/loginDesktopClientByToken.action', {
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ desktopToken: token, sensors_anon_id: '' }).toString(),
});
feed(r0.setCookie);
console.log('tokenLogin code', r0.json?.code, 'cookies', [...jar.keys()].join(','));
const nt = r0.json?.data?.token || r0.json?.data?.accessToken;
const tok = nt || token;

const info = await req('GET', WEB + '/acx/user/users/current-user-info?includeToken=true&refresh=true', {
  headers: { Token: tok, Cookie: cookieHeader(), Accept: 'application/json', source: 'Electron', version: '4.2.3' },
});
const d = info.json?.data || {};
console.log('user-info keys:', Object.keys(d).join(','));
const phoneArg = (process.argv[2] || '').trim();
const phone = /^\d{11}$/.test(phoneArg) ? phoneArg
  : (d.mobilephoneNum || d.telephone || d.phone || d.mobile || cfg.phone || cfg.phoneNum || '');
console.log('phone found:', phone ? phone.slice(0, 3) + '****' + phone.slice(-4) : '(none)');
if (!/^\d{11}$/.test(phone)) { console.log('绑定手机号缺失或被掩码，终止（不发码）'); process.exit(0); }

// 变体 A：参考实现口径 —— 仅 form Content-Type + scnet-client UA
const a = await req('POST', WEB + '/ac/api/auth/sendDesktopClientPhoneCode.action', {
  headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': 'scnet-client/4.1.2' },
  body: new URLSearchParams({ phoneNum: phone }).toString(),
});
console.log('[A 参考头] status', a.status, 'code', a.json?.code, 'msg', a.json?.msg, 'cookies', a.setCookie.length);
if (String(a.json?.code) !== '0') {
  // 变体 B：桌面端 axios 默认头 + UA
  const b = await req('POST', WEB + '/ac/api/auth/sendDesktopClientPhoneCode.action', {
    headers: {
      'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
      'user-agent': 'scnet-client/4.2.3', source: 'Electron', version: '4.2.3',
      accept: 'application/json', 'accept-encoding': 'gzip, deflate, br',
    },
    body: new URLSearchParams({ phoneNum: phone }).toString(),
  });
  console.log('[B 桌面头+UA] status', b.status, 'code', b.json?.code, 'msg', b.json?.msg);
  if (String(b.json?.code) !== '0') {
    // 变体 C：带会话 Cookie（jsessionid/Token）+ UA
    const c = await req('POST', WEB + '/ac/api/auth/sendDesktopClientPhoneCode.action', {
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'user-agent': 'scnet-client/4.2.3', Cookie: cookieHeader(),
      },
      body: new URLSearchParams({ phoneNum: phone }).toString(),
    });
    console.log('[C 带会话Cookie] status', c.status, 'code', c.json?.code, 'msg', c.json?.msg);
  }
}