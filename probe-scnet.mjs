// probe-scnet.mjs — 用桌面端已有 accessToken 实测 scnet 管理面 + LLM 面全链路。
// 用法: node probe-scnet.mjs [--mint]   （--mint 才允许创建 Activity API Key；默认只读查询）
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { gunzipSync, inflateSync } from 'node:zlib';

const WEB = 'https://www.scnet.cn';
const LLM = 'https://api.scnet.cn/api/llm/v1';
const mint = process.argv.includes('--mint');
const cfg = JSON.parse(fs.readFileSync(path.join(process.env.APPDATA, 'scnet-client', 'config.json'), 'utf8'));
let token = cfg.accessToken;
const mask = (s) => (s && s.length > 12 ? s.slice(0, 6) + '…' + s.slice(-6) : '***');

function req(method, url, { headers = {}, body = null } = {}) {
  const args = ['-sS', '--max-time', '60', '-X', method, url, '-D', '-'];
  for (const [k, v] of Object.entries(headers)) args.push('-H', `${k}: ${v}`);
  if (body != null) args.push('-H', 'Content-Type: application/json', '--data-raw', typeof body === 'string' ? body : JSON.stringify(body));
  const r = spawnSync('curl.exe', args, { maxBuffer: 64 * 1024 * 1024 });
  const raw = r.stdout || Buffer.alloc(0);
  const sep = raw.indexOf('\r\n\r\n');
  const headText = raw.slice(0, sep).toString('utf8');
  let bodyBuf = raw.slice(sep + 4);
  const enc = /content-encoding:\s*(\S+)/i.exec(headText)?.[1]?.toLowerCase();
  if (enc === 'gzip') bodyBuf = gunzipSync(bodyBuf);
  else if (enc === 'deflate') bodyBuf = inflateSync(bodyBuf);
  const status = parseInt(headText.split('\r\n')[0].split(' ')[1], 10);
  const setCookie = [...headText.matchAll(/set-cookie:\s*([^\r\n]+)/gi)].map((m) => m[1].split(';')[0]);
  let json = null;
  try { json = JSON.parse(bodyBuf.toString('utf8')); } catch {}
  return { status, json, text: bodyBuf.toString('utf8'), setCookie, headText };
}
const mgmt = (method, url, body) => { const r = req(method, WEB + url, { headers: { Token: token, Cookie: cookieHeader(), Accept: 'application/json' }, body }); feed(r.setCookie); return r; };
const jar = new Map();
function feed(setCookie) {
  for (const c of setCookie || []) {
    const [pair] = c.split(';');
    const i = pair.indexOf('=');
    if (i > 0) jar.set(pair.slice(0, i).trim(), pair.trim());
  }
}
function cookieHeader() { return [...jar.values()].join('; '); }

console.log('== 0. tokenLogin（用桌面 accessToken 重建会话 Cookie）');
let r0 = req('POST', WEB + '/ac/api/auth/loginDesktopClientByToken.action', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ desktopToken: token, sensors_anon_id: '' }).toString() });
feed(r0.setCookie);
console.log('status', r0.status, 'code', r0.json?.code, 'msg', r0.json?.msg, 'cookies', [...jar.keys()].join(','));
const nt = r0.json?.data?.token || r0.json?.data?.accessToken;
if (nt) { token = nt; console.log('new token', mask(token)); }
if (String(r0.json?.code) !== '0') console.log(r0.text.slice(0, 300));

console.log('== 1. current-user-info（Token 头鉴权）');
let r = mgmt('GET', '/acx/user/users/current-user-info?includeToken=true&refresh=true');
console.log('status', r.status, 'code', r.json?.code, 'user', r.json?.data?.userName, 'id', r.json?.data?.id);
if (r.json?.data?.accessToken) { token = r.json.data.accessToken; console.log('refreshed token', mask(token)); }
if (r.status !== 200 || String(r.json?.code) !== '0') { console.log(r.text.slice(0, 400)); }

console.log('\n== 2. 团队账户（Leader accountId）');
r = mgmt('GET', '/acx/user/customer/group/curuser-group-names');
const groups = Array.isArray(r.json?.data) ? r.json.data : [];
const leader = groups.find((g) => g?.groupRole === 'Leader' || g?.isGroupLeader === 'Leader');
console.log('status', r.status, 'groups', groups.length, 'leader accountId', leader?.accountId, 'groupId', leader?.groupId);
const accountId = leader?.accountId || '';

console.log('\n== 3. 模型服务开通状态');
if (accountId) {
  r = mgmt('GET', `/acx/llm/account/config/status?accountId=${accountId}`);
  console.log('status', r.status, 'modelServiceEnabled', r.json?.data?.modelServiceEnabled);
}

console.log('\n== 4. Activity API Key（免费额度 KEY）');
let key = null;
const pick = (x) => (typeof x === 'string' ? x : x?.apiKey ?? x?.apikey ?? x?.key ?? x?.data?.apiKey ?? null);
if (mint) {
  r = mgmt('POST', '/acx/llm/api-key/createActivityApiKey', {});
  console.log('createActivityApiKey status', r.status, 'code', r.json?.code, 'msg', r.json?.msg);
  key = pick(r.json?.data) || pick(r.json);
  if (key) console.log('activity key', mask(key));
}
if (!key) {
  // 只读：列出已有 key，找可用 key
  r = mgmt('POST', '/acx/llm/api-key/query', { serviceType: 'model', page: 1, size: 100, ...(accountId ? { accountId } : {}) });
  const recs = Array.isArray(r.json?.data) ? r.json.data : r.json?.data?.records || [];
  console.log('query status', r.status, 'keys', recs.length, recs.map((k) => `${k.apiKeyName}/${k.keyStatus}`).join(', '));
  const cand = recs.find((k) => String(k.keyStatus) === '100');
  if (cand) {
    const d = mgmt('GET', `/acx/llm/api-key/detail?id=${cand.id}`);
    key = pick(d.json?.data) || pick(d.json);
    console.log('detail status', d.status, 'key', mask(key));
  }
}

console.log('\n== 5. LLM models（Bearer KEY）');
if (key) {
  r = req('GET', LLM + '/models', { headers: { Authorization: `Bearer ${key}`, Accept: 'application/json' } });
  const ids = (r.json?.data || []).map((m) => m.id);
  console.log('status', r.status, 'models', ids.length, ids.slice(0, 20).join(', '));
  if (r.status !== 200) console.log(r.text.slice(0, 300));

  console.log('\n== 6. chat/completions 流式 + usage');
  const chat = req('POST', LLM + '/chat/completions', {
    headers: { Authorization: `Bearer ${key}`, Accept: 'text/event-stream' },
    body: { model: ids.find((i) => /GLM-5\.3-Flash|SCNet-Max/.test(i)) || ids.find((i) => /flash|Flash/.test(i)) || ids[0], messages: [{ role: 'user', content: '回复两个字：收到' }], stream: true, stream_options: { include_usage: true } },
  });
  const frames = chat.text.split('\n').filter((l) => l.startsWith('data:'));
  let content = '', usage = null, finish = null;
  for (const line of frames) {
    const d = line.slice(5).trim();
    if (d === '[DONE]') continue;
    try {
      const v = JSON.parse(d);
      for (const c of v.choices || []) { if (c.delta?.content) content += c.delta.content; if (c.finish_reason) finish = c.finish_reason; }
      if (v.usage) usage = v.usage;
    } catch {}
  }
  console.log('status', chat.status, 'frames', frames.length, 'finish', finish, 'content', JSON.stringify(content), 'usage', JSON.stringify(usage));
  if (chat.status !== 200) console.log(chat.text.slice(0, 300));
} else console.log('(无 KEY，跳过 LLM 面)');

console.log('\n== 7. 免费额度统计');
if (accountId) {
  r = mgmt('POST', '/acx/charge/account/llmapi/resource/list/statistics', { accountId });
  console.log('status', r.status, 'code', r.json?.code, 'totalBalance', r.json?.data?.totalBalance, 'totalUsed', r.json?.data?.totalUsed, 'list', (r.json?.data?.list || []).map((x) => `${x.resourceId}:${x.balance}/${x.status}`).join(', '));
  if (String(r.json?.code) !== '0') console.log(r.text.slice(0, 300));
}