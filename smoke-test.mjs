// smoke-test.mjs — 在没有 Agent2API 客户端的情况下端到端验证 SCNet 插件 WASM。
// 用 Node 模拟宿主 ABI（agent2api.call/read），HTTP 走系统 curl.exe 同步转发（不带 --compressed，
// 与真实宿主一致，验证插件自己的 gzip/deflate 解码）。真实调用 www.scnet.cn / api.scnet.cn。
// 用法：node smoke-test.mjs [scnet.wasm 路径]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

const wasmPath = process.argv[2] || path.join(import.meta.dirname, 'dist', 'scnet.wasm');
const cfg = JSON.parse(fs.readFileSync(path.join(process.env.APPDATA, 'scnet-client', 'config.json'), 'utf8'));
const desktopToken = cfg.accessToken || '';
// 桌面会话被客户端清空时回退到客户端凭据目录的 KEY（LLM 链路仍可全验）
let clientKey = '';
try {
  const dir = path.join(os.homedir(), '.sclaw', 'agent', 'scnet-credentials');
  for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.json'))) {
    const d = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    const k = d?.scnet?.key;
    if (typeof k === 'string' && k.length > 10) { clientKey = k; break; }
  }
} catch {}
const mask = (t) => (t && t.length > 10 ? '…' + t.slice(-6) : '***');
console.log('[cred] 桌面 accessToken', mask(desktopToken), '| 客户端 KEY', mask(clientKey));
if (!desktopToken && !clientKey) throw new Error('无可用凭据：桌面 accessToken 与客户端 KEY 目录均为空');

// 与桌面端 app.get-serial-number 完全同源：Win32_BIOS.SerialNumber
const bios = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '(Get-CimInstance Win32_BIOS).SerialNumber'], { encoding: 'utf8' });
const serial = (bios.stdout || '').trim();
console.log('[device] BIOS 序列号:', serial || '(空)');

// ---- 宿主状态 ----
let account = null;
let catalog = {};
const streams = new Map();
const output = { head: null, chunks: [], events: [] };
let httpSeq = 0;
const stateStore = new Map();
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'a2a-scnet-smoke-'));

function curl(method, url, headers, bodyBuf, timeoutMs) {
  const id = 'http-' + (++httpSeq);
  const hdrFile = path.join(tmp, id + '.hdr'), bodyFile = path.join(tmp, id + '.body');
  const args = ['-sS', '-X', method, url, '--max-time', String(Math.max(5, Math.ceil((timeoutMs || 30000) / 1000))), '-D', hdrFile, '-o', bodyFile];
  for (const [k, v] of Object.entries(headers || {})) args.push('-H', `${k}: ${v}`);
  if (bodyBuf && bodyBuf.length) {
    const reqFile = path.join(tmp, id + '.req');
    fs.writeFileSync(reqFile, bodyBuf);
    args.push('--data-binary', '@' + reqFile);
  }
  const r = spawnSync('curl.exe', args, { timeout: (timeoutMs || 30000) + 10000 });
  if (r.error) throw new Error('curl 失败: ' + r.error.message);
  const hdrText = fs.existsSync(hdrFile) ? fs.readFileSync(hdrFile, 'utf8') : '';
  const blocks = hdrText.split(/\r?\n\r?\n/).filter((b) => /^HTTP\//.test(b));
  const last = blocks[blocks.length - 1] || 'HTTP/1.1 502 Bad Gateway';
  const lines = last.split(/\r?\n/);
  const status = parseInt(lines[0].split(' ')[1], 10) || 502;
  const hdrs = {}; const raw = [];
  for (const line of lines.slice(1)) {
    const i = line.indexOf(':');
    // 保留原始大小写（真实宿主原样透传，如 Content-Encoding），验证插件不区分大小写取值
    if (i > 0) { const k = line.slice(0, i).trim(); const v = line.slice(i + 1).trim(); hdrs[k] = v; raw.push([k, v]); }
  }
  const body = fs.existsSync(bodyFile) ? fs.readFileSync(bodyFile) : Buffer.alloc(0);
  streams.set(id, { body, offset: 0 });
  return { status, headers: hdrs, headers_raw: raw, id };
}

function hostDispatch(method, params) {
  switch (method) {
    case 'clock.now': return Date.now();
    case 'account.get':
      if (!account) throw { message: '没有选中账号', code: 'no_account' };
      return account;
    case 'account.update': {
      const ok = JSON.stringify(params.expect) === JSON.stringify(account.secret);
      if (ok) { account.secret = params.secret; account.public = params.public; }
      return { updated: ok };
    }
    case 'catalog.get': return catalog;
    case 'lock.acquire': return 'lock-1';
    case 'lock.release': return {};
    case 'http.open': {
      const body = params.body ? Buffer.from(params.body, 'base64') : null;
      return curl(params.method, params.url, params.headers, body, params.timeout_ms);
    }
    case 'http.read': {
      const s = streams.get(params.id);
      if (!s) throw { message: '未知 http 句柄' };
      if (s.offset >= s.body.length) return { done: true };
      const chunk = s.body.subarray(s.offset, s.offset + 65536);
      s.offset += chunk.length;
      return { done: false, data: chunk.toString('base64') };
    }
    case 'http.close': streams.delete(params.id); return {};
    case 'stream.head': output.head = params; return {};
    case 'stream.chunk': output.chunks.push(Buffer.from(params.data, 'base64')); return {};
    case 'stream.event': output.events.push(params); return {};
    case 'resource.create': throw { message: '资源通道不可用', code: 'forbidden' };
    case 'random.bytes': return crypto.randomBytes(params.length).toString('base64');
    case 'client_device.machine_id': return null; // 宿主未授权设备指纹：插件回退到手动 device_serial
    case 'state.get': {
      const e = stateStore.get(`${params.scope}:${params.key}`);
      return { revision: e?.revision || 0, schema: params.schema || 1, value: e?.value ?? null, compatible: true };
    }
    case 'state.compare_exchange': {
      const k = `${params.scope}:${params.key}`;
      const rev = stateStore.get(k)?.revision || 0;
      if (rev !== params.revision) return { updated: false };
      stateStore.set(k, { revision: rev + 1, value: params.value });
      return { updated: true };
    }
    default:
      console.log('[host] 未模拟的方法:', method);
      return {};
  }
}

// ---- 实例化 WASM ----
const wasmBytes = fs.readFileSync(wasmPath);
let instance, pending = null;
const imports = {
  agent2api: {
    call(ptr, len) {
      const req = JSON.parse(Buffer.from(instance.exports.memory.buffer, ptr, len).toString('utf8'));
      let reply;
      try { reply = { result: hostDispatch(req.method, req.params) }; }
      catch (e) { reply = { error: typeof e === 'object' && e.message ? e : { message: String(e) } }; }
      pending = Buffer.from(JSON.stringify(reply));
      return pending.length;
    },
    read(ptr, cap) {
      new Uint8Array(instance.exports.memory.buffer, ptr, cap).set(pending.subarray(0, cap));
      return pending.length;
    },
  },
};
const mod = await WebAssembly.instantiate(wasmBytes, imports);
instance = mod.instance;
console.log('[wasm] ABI 版本:', instance.exports.a2a_abi_version(), '消息上限:', instance.exports.a2a_message_limit());

function callPlugin(method, params) {
  const bytes = Buffer.from(JSON.stringify({ method, params }));
  const ptr = instance.exports.a2a_alloc(bytes.length);
  new Uint8Array(instance.exports.memory.buffer, ptr, bytes.length).set(bytes);
  const ret = instance.exports.a2a_call(ptr, bytes.length);
  const len = Number(ret >> 32n), outPtr = Number(ret & 0xffffffffn);
  const reply = JSON.parse(Buffer.from(instance.exports.memory.buffer, outPtr, len).toString('utf8'));
  if (reply.error) throw new Error(`[${method}] ${reply.error.message} (${reply.error.code || '-'})`);
  return reply.result;
}

// ---- 测试序列 ----
const info = callPlugin('init', {})[0];
console.log('[init] provider:', info.id, '| 能力:', JSON.stringify(info.capabilities));
console.log('[init] login_methods:', info.login_methods.map((m) => `${m.kind}${m.button ? '+button' : ''}`).join(', '));
console.log('[ping]', callPlugin('ping', {}));

const normalized = desktopToken
  ? callPlugin('account.normalize', { secret: { desktop_token: desktopToken } })
  : callPlugin('account.normalize', { secret: { api_key: clientKey, device_serial: serial } });
console.log('[normalize] identity:', normalized.identity, '| 展示名:', normalized.public.name, '| KEY:', mask(normalized.secret.api_key));
account = { id: 'acc-smoke-1', provider: 'scnet', identity: normalized.identity, secret: normalized.secret, public: normalized.public };
if (serial) account.secret.device_serial = serial; // 模拟用户在 KEY/设备券场景填写的序列号

// 宿主受控任务入口：admin.action 短信。非法手机号应命中插件参数校验（而非"不支持此操作"）
let smsRouteOk = false;
try {
  callPlugin('admin.action', { action: 'login.sms.send', payload: { methodIndex: 1, phone: '123', countryCode: '86' } });
} catch (e) { smsRouteOk = /11 位/.test(e.message); console.log('[sms.send/admin] 路由命中 ✔:', e.message); }
if (!smsRouteOk) throw new Error('admin.action 短信入口未命中（宿主会报"插件不支持此操作"）');

// 公开视图宿主口径：只允许标量字符串/布尔
const viewNow = callPlugin('account.view', { secret: normalized.secret });
for (const [k, v] of Object.entries(viewNow)) {
  if (!['string', 'boolean'].includes(typeof v)) throw new Error(`view 字段 ${k} 类型无效: ${typeof v}`);
}
console.log('[view] 全标量 ✔:', Object.keys(viewNow).join(','));

// 常驻表单入口：normalize 收 username/password（空密码应命中参数校验，不发上游请求）
let formOk = false;
try {
  callPlugin('account.normalize', { source: { kind: 'manual', payload: { methodIndex: 0, inputs: { username: 'smoke', password: '' } } } });
} catch (e) { formOk = /请填写账号与密码/.test(e.message); console.log('[normalize/form] 路由命中 ✔:', e.message); }
if (!formOk) throw new Error('normalize 常驻表单入口未命中');

const ensured = callPlugin('token.ensure', {});
console.log('[ensure] api_key:', mask(ensured));

const refreshed = callPlugin('models.refresh', {});
catalog = { models: refreshed.models, meta: refreshed.meta };
console.log('[models] refreshed:', refreshed.refreshed, 'count:', refreshed.count);

let usage = { windows: [] };
try { usage = callPlugin('usage.query', {}); } catch (e) { console.log('[usage] 跳过（无管理面会话）:', e.message); }
for (const w of usage.windows || []) console.log('[usage]', w.label, '| 上限:', w.limit, w.unit, '| 已用:', w.amount);

// ---- 活动自动领取（签到）：宿主入口 checkin.claim / claim.status ----
let preview = { status: 'unknown' };
try { preview = callPlugin('claim.status', {}); } catch (e) { console.log('[claim.status] 跳过:', e.message); }
console.log('[claim.status] status:', preview.status, '| claimable:', preview.claimable, '| activities:', JSON.stringify(preview.activities));
const checkin = callPlugin('checkin.claim', {});
console.log('[checkin.claim] outcome:', checkin.outcome, '|', checkin.message);
console.log('[checkin.claim] claimed:', JSON.stringify(checkin.claimed), '| skipped:', JSON.stringify(checkin.skipped), '| failed:', JSON.stringify(checkin.failed), '| serialUsed:', checkin.serialUsed);

// ---- 免费模型对话 ----
output.head = null; output.chunks = []; output.events = [];
const ids = (catalog.models || []).map((m) => m.id);
const chatModel = ['GLM-5.3-Flash', 'SCNet-Max'].find((m) => ids.includes(m)) || ids[0] || 'GLM-5.3-Flash';
console.log('[chat] 选用模型:', chatModel);
callPlugin('conversation', { body: { model: chatModel, messages: [{ role: 'user', content: '只回复两个字：收到' }], max_tokens: 200 } });
const sse = Buffer.concat(output.chunks).toString('utf8');
let content = '', finish = null, done = false, usageFrame = null, frames = 0;
for (const line of sse.split('\n')) {
  if (!line.startsWith('data:')) continue;
  const data = line.slice(5).trim();
  if (data === '[DONE]') { done = true; continue; }
  const v = JSON.parse(data); frames++;
  for (const c of v.choices || []) {
    if (c.delta?.content) content += c.delta.content;
    if (c.finish_reason) finish = c.finish_reason;
  }
  if (v.usage) usageFrame = v.usage;
}
console.log('[chat] head:', output.head?.status, '| SSE 帧:', frames, '| finish:', finish, '| [DONE]:', done, '| 内容:', JSON.stringify(content));
console.log('[chat] usage 帧:', usageFrame ? `prompt=${usageFrame.prompt_tokens} completion=${usageFrame.completion_tokens} cached=${usageFrame.prompt_tokens_details?.cached_tokens ?? 0}` : '无');

// ---- 402 归类 ----
const cls = callPlugin('classify', { status: 402, body: { error: { message: 'Insufficient Balance' } } });
console.log('[classify 402]', cls.kind, cls.status);

// ---- 三种登录入口形状 ----
const methods = callPlugin('admin.action', { action: 'auth.methods', provider: 'scnet', payload: { locale: 'zh-CN' } });
console.log('[auth.methods]', methods.methods.map((m) => `${m.methodIndex}:${m.type}:${m.label}`).join(' | '));

const start = callPlugin('login.start', { flow: 'smokeflow1', method: 'browser', payload: { locale: 'zh-CN', methodIndex: 0, inputs: {} } });
const inter = start.interaction || start.pending?.interaction;
console.log('[login.start] 密码交互字段:', (inter?.fields || []).map((f) => `${f.key}${f.secret ? '(secret)' : ''}`).join(', '), '| browserMode:', start.login_ui?.browserMode);
callPlugin('login.cancel', { flow: 'smokeflow1' });
console.log('[login.cancel] ok');
// 墓碑后允许重新发起；取消后的 poll 才报"过期或取消"
const start2 = callPlugin('login.start', { flow: 'smokeflow2', method: 'browser', payload: { locale: 'zh-CN', methodIndex: 0, inputs: {} } });
console.log('[login.start#2] 取消后可重新发起:', !!start2.interaction);
const pollPending = callPlugin('login.poll', { flow: 'smokeflow2' });
console.log('[login.poll#2] 进行中:', pollPending.state);
callPlugin('login.cancel', { flow: 'smokeflow2' });
const pollDead = callPlugin('login.poll', { flow: 'smokeflow2' });
console.log('[login.poll#2] 取消后:', pollDead.state, pollDead.message);

if (!done || !finish || !content) throw new Error('对话流未完整结束');
if (!usageFrame) throw new Error('缺少 usage 帧（tokens/s 会显示 —）');
console.log('\n全部通过 ✔  插件可在 Agent2API 中导入使用。');
fs.rmSync(tmp, { recursive: true, force: true });