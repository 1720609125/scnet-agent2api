// check-activity.mjs — 核对活动券协议：列表字段 / redeem-status / claim-and-redeem / 设备券 redeem。
// 用法: node check-activity.mjs [--claim]   （默认只读；--claim 才真领）
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { gunzipSync, inflateSync, brotliDecompressSync } from 'node:zlib';

const WEB = 'https://www.scnet.cn';
const claim = process.argv.includes('--claim');
const cfg = JSON.parse(fs.readFileSync(path.join(process.env.APPDATA, 'scnet-client', 'config.json'), 'utf8'));
let token = cfg.accessToken;
const jar = new Map();
const feed = (cs) => { for (const c of cs || []) { const [p] = c.split(';'); const i = p.indexOf('='); if (i > 0) jar.set(p.slice(0, i).trim(), p.trim()); } };
const cookieHeader = () => [...jar.values()].join('; ');

function req(method, url, { headers = {}, body = null, form = null } = {}) {
  const args = ['-sS', '--max-time', '60', '-X', method, url, '-D', '-'];
  for (const [k, v] of Object.entries(headers)) args.push('-H', `${k}: ${v}`);
  if (form != null) args.push('-H', 'Content-Type: application/x-www-form-urlencoded', '--data-raw', form);
  else if (body != null) args.push('-H', 'Content-Type: application/json', '--data-raw', JSON.stringify(body));
  const r = spawnSync('curl.exe', args, { maxBuffer: 64 * 1024 * 1024 });
  const raw = r.stdout || Buffer.alloc(0);
  const sep = raw.indexOf('\r\n\r\n');
  const headText = raw.slice(0, sep).toString('utf8');
  let bodyBuf = raw.slice(sep + 4);
  const enc = /content-encoding:\s*(\S+)/i.exec(headText)?.[1]?.toLowerCase();
  if (enc === 'gzip') bodyBuf = gunzipSync(bodyBuf);
  else if (enc === 'deflate') bodyBuf = inflateSync(bodyBuf);
  else if (enc === 'br') bodyBuf = brotliDecompressSync(bodyBuf);
  feed([...headText.matchAll(/set-cookie:\s*([^\r\n]+)/gi)].map((m) => m[1].split(';')[0]));
  let json = null; try { json = JSON.parse(bodyBuf.toString('utf8')); } catch {}
  return { status: parseInt(headText.split('\r\n')[0].split(' ')[1], 10), json, text: bodyBuf.toString('utf8') };
}
const mgmt = (m, u, b) => req(m, WEB + u, { headers: { Token: token, Cookie: cookieHeader(), Accept: 'application/json', source: 'Electron', version: '4.2.3', 'Accept-Encoding': 'gzip, deflate, br' }, body: b });

const r0 = req('POST', WEB + '/ac/api/auth/loginDesktopClientByToken.action', { form: new URLSearchParams({ desktopToken: token, sensors_anon_id: '' }).toString() });
if (r0.json?.data?.token || r0.json?.data?.accessToken) token = r0.json.data.token || r0.json.data.accessToken;
const ui = mgmt('GET', '/acx/user/users/current-user-info?includeToken=true&refresh=true');
if (ui.json?.data?.accessToken) token = ui.json.data.accessToken;
const userId = String(ui.json?.data?.id || '');
console.log('session ok, userId', userId);

console.log('\n== A. 活动列表字段');
const list = mgmt('POST', '/acx/operation/market/activity/published/list', { activityName: '', activityType: 'clientActivity', createBy: '', endTime: '', page: 1, size: 20, startTime: '', status: 'enable', timeType: 'activityTime' });
const records = list.json?.data?.records || [];
console.log('code', list.json?.code, 'total', list.json?.data?.total, 'records', records.length);
for (const r of records) console.log('  ', JSON.stringify({ marketActivityId: r.marketActivityId, activityCode: r.activityCode, activityName: r.activityName, eligible: r.eligible, status: r.status, activityStatus: r.activityStatus }));

const codes = records.map((r) => r.marketActivityId || r.activityCode).filter(Boolean);
console.log('\n== B. redeem-status（批量）');
if (codes.length) {
  const st = mgmt('POST', '/acx/market/coupon/redeem-status', { activityCodeList: codes, activityCode: codes[0] });
  console.log('code', st.json?.code, JSON.stringify(st.json?.data)?.slice(0, 600));
}

console.log('\n== C. 设备券 redeem-status');
const dst = mgmt('POST', '/acx/market/coupon/redeem-status', { activityCodeList: ['2kFHnfgb', '4BORvkfC'], activityCode: '2kFHnfgb' });
console.log('code', dst.json?.code, JSON.stringify(dst.json?.data)?.slice(0, 400));

const serial = (spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '(Get-CimInstance Win32_BIOS).SerialNumber'], { encoding: 'utf8' }).stdout || '').trim();
const cipher = crypto.createCipheriv('aes-128-ecb', Buffer.from('1234567890abcdef', 'utf8'), null);
const coupon = serial ? Buffer.concat([cipher.update(Buffer.from(serial, 'utf8')), cipher.final()]).toString('base64') : '';
// node 默认 PKCS7 padding，与 crypto-js Pkcs7 一致
console.log('serial', JSON.stringify(serial), 'coupon', coupon);

if (claim) {
  console.log('\n== D. claim-and-redeem（真领）');
  for (const c of codes) {
    const r = mgmt('POST', '/acx/market/coupon/claim-and-redeem', { activityCode: c });
    console.log('  ', c, '→', r.json?.code, JSON.stringify(r.json?.msg || r.json?.message || r.json?.data || '').slice(0, 200));
  }
  console.log('\n== E. 设备券 activity/redeem（真领）');
  for (const [code, cc] of [['2kFHnfgb', coupon], ['4BORvkfC', '']]) {
    const r = mgmt('POST', '/acx/market/coupon/activity/redeem', { activityCode: code, couponCode: cc });
    console.log('  ', code, '→', r.json?.code, JSON.stringify(r.json?.msg || r.json?.message || r.json?.data || '').slice(0, 200), r.json?.code === '0' ? '' : r.text.slice(0, 200));
  }
} else {
  console.log('\n(只读模式；加 --claim 真领)');
}