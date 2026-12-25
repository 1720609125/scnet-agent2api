// test-password-captcha.mjs — 离线验证 SCNet 4.4.1 账号密码登录图形验证码流程
// 用法：node test-password-captcha.mjs
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const wasmPath = path.join('dist', 'scnet.wasm');
const wasmBytes = fs.readFileSync(wasmPath);

const account = {
  id: 'acc-pwd', provider: 'scnet', identity: '',
  name: '', public: {}, secret: {},
};
const stateStore = new Map();
const streams = new Map();
let httpSeq = 0;
let captchaSeq = 0;
const captchaCodes = new Map();
const seenLoginHeaders = [];
const seenLoginForms = [];
let loginSeq = 0;
const seenUrls = [];

// 仅在宿主校验时检查 JPEG 魔数的合法最小 JPEG 字节。
const jpegBytes = Buffer.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
  0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9,
]);
const CAPTCHA_CODES = ['AB12', 'CD34'];
const ok = (data, extra = {}) => Buffer.from(JSON.stringify({ code: 0, data, ...extra }), 'utf8');
const json = (value, status = 200, headers = {}) => ({
  status, headers: { 'content-type': 'application/json', ...headers },
  body: Buffer.from(JSON.stringify(value), 'utf8'),
});

function hostDispatch(method, params) {
  switch (method) {
    case 'clock.now': return Date.now();
    case 'account.get': return account;
    case 'account.update':
      account.secret = params.secret;
      account.public = params.public;
      return { updated: true };
    case 'catalog.get': return {};
    case 'lock.acquire': return 'lock-1';
    case 'lock.release': return {};
    case 'random.bytes': return crypto.randomBytes(params.length).toString('base64');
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
    case 'http.open': {
      const url = String(params.url || '');
      seenUrls.push(url);
      const headers = params.headers || {};
      let reply;
      if (url.includes('/ac/api/auth/isNeedCpatcha.action')) {
        reply = json({ msg: 'success', code: '0', data: true }, 200, {
          'set-cookie': 'JSESSIONID=need-session; Path=/',
        });
      } else if (url.includes('/ac/api/auth/getClientCaptcha.action')) {
        const id = ++captchaSeq;
        const key = `captcha:TEST${id}`;
        captchaCodes.set(key, CAPTCHA_CODES[(id - 1) % CAPTCHA_CODES.length]);
        const image = Buffer.concat([jpegBytes, Buffer.from([id])]).toString('base64');
        reply = json({
          msg: 'success', code: '0',
          data: `data:image/jpeg;base64,${image}`,
          captchaKey: key,
        }, 200, { 'set-cookie': `JSESSIONID=cap-${id}; Path=/` });
      } else if (url.includes('loginDesktopClient.action')) {
        loginSeq++;
        seenLoginHeaders.push(headers);
        const form = new URLSearchParams(Buffer.from(params.body || '', 'base64').toString('utf8'));
        const fields = Object.fromEntries(form.entries());
        seenLoginForms.push(fields);
        const key = fields.captchaKey || '';
        const expected = captchaCodes.get(key);
        if (key && fields.captcha !== expected) {
          reply = json({ msg: 'code is invalid or error', code: '1006' });
        } else if (fields.username !== 'user1' || !fields.password || fields.password === 'secret123') {
          reply = json({ msg: 'user not exits or password is not correct', code: '1014' });
        } else {
          reply = json({ msg: 'success', code: '0', data: { token: 'tk-password-login' } }, 200, {
            'set-cookie': 'SESSION=login-session; Path=/',
          });
        }
      } else if (url.includes('current-user-info')) {
        reply = json({ msg: 'success', code: '0', data: {
          accessToken: 'tk-password-login', id: 'u-pwd', userName: 'pwd-user',
        } });
      } else if (url.includes('curuser-group-list')) {
        reply = json({ msg: 'success', code: '0', data: [
          // 回归 issue #2：未充值免费号 accountStatus=Disable，但仍可正常登录并使用免费额度
          { accountId: 'acct-pwd', groupId: 'grp-pwd', isGroupLeader: 'Leader', accountStatus: 'Disable' },
        ] });
      } else if (url.includes('config/status')) {
        reply = json({ msg: 'success', code: '0', data: { modelServiceEnabled: 1 } });
      } else if (url.includes('createActivityApiKey')) {
        reply = json({ msg: 'success', code: '0', data: { apiKey: 'sk-activity-password' } });
      } else if (url.includes('/llm/v1/models')) {
        reply = json({ object: 'list', data: [{ id: 'GLM-5.3-Flash' }] });
      } else {
        reply = json({ error: 'unexpected url' }, 404);
      }
      const id = 'h' + (++httpSeq);
      streams.set(id, { body: reply.body, offset: 0 });
      const headersRaw = Object.entries(reply.headers);
      return { status: reply.status, headers: reply.headers, headers_raw: headersRaw, id };
    }
    case 'http.read': {
      const s = streams.get(params.id);
      if (!s || s.offset >= s.body.length) return { done: true };
      const chunk = s.body.subarray(s.offset, s.offset + 65536);
      s.offset += chunk.length;
      return { done: false, data: chunk.toString('base64') };
    }
    case 'http.close': streams.delete(params.id); return {};
    default:
      console.log('[host] 未模拟:', method);
      return {};
  }
}

let instance, pending = null;
const imports = {
  agent2api: {
    call(ptr, len) {
      const req = JSON.parse(Buffer.from(instance.exports.memory.buffer, ptr, len).toString('utf8'));
      let reply;
      try { reply = { result: hostDispatch(req.method, req.params) }; }
      catch (e) { reply = { error: { message: String(e) } }; }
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

function callPlugin(method, params) {
  const bytes = Buffer.from(JSON.stringify({ method, params }));
  const ptr = instance.exports.a2a_alloc(bytes.length);
  new Uint8Array(instance.exports.memory.buffer, ptr, bytes.length).set(bytes);
  const ret = instance.exports.a2a_call(ptr, bytes.length);
  const len = Number(ret >> 32n), outPtr = Number(ret & 0xffffffffn);
  return JSON.parse(Buffer.from(instance.exports.memory.buffer, outPtr, len).toString('utf8'));
}
function okCall(method, params) {
  const r = callPlugin(method, params);
  if (r.error) throw new Error(`[${method}] ${r.error.message} (${r.error.code || '-'})`);
  return r.result;
}
function expectError(label, method, params, mustInclude, mustCode) {
  const r = callPlugin(method, params);
  if (!r.error) throw new Error(`[${label}] 应当报错却成功了: ` + JSON.stringify(r.result));
  if (mustInclude && !String(r.error.message).includes(mustInclude)) {
    throw new Error(`[${label}] 报错文案不含「${mustInclude}」: ${r.error.message}`);
  }
  if (mustCode && r.error.code !== mustCode) {
    throw new Error(`[${label}] 错误码应为 ${mustCode}，实际 ${r.error.code}`);
  }
  return r.error;
}

let pass = 0;
const check = (cond, msg) => { if (!cond) throw new Error('断言失败: ' + msg); pass++; };

// 与宿主 wasm_login_host.rs 的 Interaction/Qr 校验同口径。
function validateHostInteraction(interaction) {
  check(interaction && typeof interaction === 'object', 'interaction 必须为对象');
  const allowed = new Set(['id', 'title', 'message', 'fields', 'captcha', 'qr']);
  check(Object.keys(interaction).every(k => allowed.has(k)), 'interaction 含未声明字段: ' + Object.keys(interaction));
  check(interaction.id && interaction.id.length <= 128 && !interaction.id.includes('\0'), 'interaction.id 无效');
  check(Buffer.byteLength(interaction.title || '') <= 256, 'title 超长');
  check(Buffer.byteLength(interaction.message || '') <= 8192, 'message 超长');
  check(Array.isArray(interaction.fields) && interaction.fields.length <= 16, 'fields 无效');
  const keys = new Set();
  for (const f of interaction.fields) {
    check(f && Object.keys(f).every(k => ['key', 'label', 'type', 'secret', 'optional', 'options'].includes(k)), 'field 含未声明字段');
    check(/^[A-Za-z0-9_-]+$/.test(f.key) && f.key.length <= 64 && !keys.has(f.key), 'field.key 无效: ' + f.key);
    keys.add(f.key);
    check(Buffer.byteLength(f.label || '') <= 256, 'field.label 超长');
    check(['text', 'select'].includes(f.type), 'field.type 无效');
    check(Array.isArray(f.options), 'field.options 必须为数组');
  }
  if (interaction.qr) {
    const qr = interaction.qr;
    check(Object.keys(qr).every(k => ['url', 'text', 'imageDataUrl', 'expiresAt'].includes(k)), 'qr 含未声明字段');
    const now = Date.now();
    check(Number.isInteger(qr.expiresAt) && qr.expiresAt > now && qr.expiresAt <= now + 900_000, 'qr.expiresAt 无效: ' + qr.expiresAt);
    check(qr.imageDataUrl && typeof qr.imageDataUrl === 'string', 'qr.imageDataUrl 缺失');
    const [header, encoded] = qr.imageDataUrl.split(',');
    check(['data:image/png;base64', 'data:image/jpeg;base64', 'data:image/webp;base64'].includes(header), 'qr 图片头无效');
    check(encoded && encoded.length <= Math.ceil(128 * 1024 / 3) * 4, 'qr 图片编码超长');
    const decoded = Buffer.from(encoded, 'base64');
    check(decoded.length <= 128 * 1024, 'qr 图片超过 128 KiB');
    check(header !== 'data:image/jpeg;base64' || decoded.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff])), 'qr JPEG 魔数无效');
    check(header !== 'data:image/png;base64' || decoded.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])), 'qr PNG 魔数无效');
  }
}

// ---------- 1. auth.methods：methodIndex 0 改为交互式登录 ----------
const methods = okCall('admin.action', { action: 'auth.methods', payload: { locale: 'zh-CN' } });
const list = Array.isArray(methods) ? methods : methods.methods;
const pwdMethod = list.find(m => m.methodIndex === 0);
check(pwdMethod && pwdMethod.type === 'oauth', '密码登录应声明为 oauth 交互式登录，实际: ' + pwdMethod?.type);
check(Array.isArray(pwdMethod.prompts) && pwdMethod.prompts.length === 0, '密码登录不应再带静态 prompts');
check(pwdMethod.browserMode === 'none', '密码登录 browserMode 应为 none');
console.log('[PASS] auth.methods：账号密码登录走交互式登录（oauth + browserMode none），由 login.start 展示验证码图片');

// ---------- 2. 静态 normalize 收到账号密码时给出引导 ----------
expectError('静态密码表单', 'account.normalize',
  { methodIndex: 0, inputs: { username: 'user1', password: 'secret123' } },
  '交互式图形验证码', 'login_method_required');
console.log('[PASS] 旧静态表单入口不再绕过图形验证码，提示改用交互式登录');

// ---------- 3. login.start：返回账号/密码/图形验证码 + 内联图片 ----------
const flow = 'flow-pwd-test';
const started = okCall('login.start', { flow, payload: { methodIndex: 0 } });
check(started.flow === flow, 'login.start flow 不一致');
check(started.interaction, 'login.start 应返回 interaction');
validateHostInteraction(started.interaction);
const step1 = started.interaction.id;
const fields1 = started.interaction.fields.map(f => f.key);
check(fields1.includes('username') && fields1.includes('password') && fields1.includes('captcha'), '交互字段应含 username/password/captcha');
check(/图形验证码/.test(started.interaction.message), '交互文案应提到图形验证码');
const qr1 = started.interaction.qr.imageDataUrl;
check(seenUrls.some(u => u.includes('/ac/api/auth/isNeedCpatcha.action')), '未查询图形验证码需求');
check(seenUrls.some(u => u.includes('/ac/api/auth/getClientCaptcha.action')), '未获取图形验证码图片');
console.log('[PASS] login.start：返回 3 个输入字段 + 内联验证码图片（通过宿主 Interaction/Qr 校验）');

// ---------- 4. 轮询稳定：同一交互与同一 expiresAt ----------
const poll1 = okCall('login.poll', { flow });
const poll2 = okCall('login.poll', { flow });
validateHostInteraction(poll1.interaction);
check(poll1.state === 'pending' && poll2.state === 'pending', 'poll 应保持 pending');
check(JSON.stringify(poll1.interaction) === JSON.stringify(poll2.interaction), 'poll 交互应保持稳定，避免宿主每秒重置输入');
console.log('[PASS] login.poll：交互签名稳定（qr.expiresAt 不变，不重置已填内容）');

// ---------- 5. 空验证码在宿主/插件层被拒绝，字段保留 ----------
const emptyCap = callPlugin('login.submit', { flow, interaction: step1, inputs: { username: 'user1', password: 'secret123', captcha: '' } });
check(emptyCap.error && emptyCap.error.message.includes('图形验证码'), '空验证码应报错');
check(okCall('login.poll', { flow }).interaction.id === step1, '空验证码不应推进/重置步骤');
console.log('[PASS] 空图形验证码被拒绝，登录步骤与验证码图片保持不变');

// ---------- 6. 错误验证码 1006 → 刷新新验证码并保持 pending ----------
const wrong = okCall('login.submit', {
  flow, interaction: step1, inputs: { username: 'user1', password: 'secret123', captcha: '0000' },
});
check(wrong.state === 'pending' && wrong.interaction, '1006 应返回 pending + 新交互');
validateHostInteraction(wrong.interaction);
const step2 = wrong.interaction.id;
check(step2 !== step1, '验证码错误后应换新 step');
check(wrong.interaction.qr.imageDataUrl !== qr1, '验证码错误后图片应刷新（新 captchaKey/图片）');
check(/错误|过期|刷新/.test(wrong.interaction.message), '新交互文案应提示验证码已刷新');
const login1 = seenLoginForms[seenLoginForms.length - 1];
check(login1.captcha === '0000' && login1.captchaKey === 'captcha:TEST1', '首次登录未提交 captcha/captchaKey');
check(Buffer.from(login1.password, 'base64').length === 64, '密码并非 RSA-512 密文');
check(login1.password !== 'secret123' && !login1.password.includes('secret123'), '密码不应明文提交');
check((seenLoginHeaders[seenLoginHeaders.length - 1]['user-agent'] || '').includes('scnet-client/4.4.1'), '密码登录缺 scnet-client/4.4.1 UA');
check((seenLoginHeaders[seenLoginHeaders.length - 1].cookie || '').includes('JSESSIONID=cap-1'), '密码登录未带验证码会话 Cookie');
console.log('[PASS] 错误验证码 1006：自动换新 captchaKey/图片、保持 pending，RSA 密文 + UA + 验证码 Cookie 均正确');

// ---------- 7. 新验证码 + 正确账号密码 → 登录成功 ----------
const done = okCall('login.submit', {
  flow, interaction: step2, inputs: { username: 'user1', password: 'secret123', captcha: 'CD34' },
});
check(done.state === 'done' && done.account, '正确验证码+密码应登录完成');
check(done.account.secret?.access_token === 'tk-password-login', '登录后 access_token 未落库');
check(done.account.secret?.cookies?.SESSION === 'SESSION=login-session', '登录会话 Cookie 未回填');
check(done.account.public?.hasToken === true, 'Activity API Key 未签发');
const login2 = seenLoginForms[seenLoginForms.length - 1];
check(login2.captcha === 'CD34' && login2.captchaKey === 'captcha:TEST2', '第二次登录未使用新 captchaKey/code');
check((seenLoginHeaders[seenLoginHeaders.length - 1].cookie || '').includes('JSESSIONID=cap-2'), '第二次登录未带新验证码 Cookie');
check(okCall('login.poll', { flow }).state === 'done', '完成后 poll 应回放 done');
console.log('[PASS] 新图形验证码通过：密码登录成功、签发 Activity Key，poll 回放 done');

// ---------- 8. 连续错误 5 次封顶 ----------
okCall('login.cancel', { flow });
seenUrls.length = 0;
captchaCodes.clear();
const s2 = okCall('login.start', { flow, payload: { methodIndex: 0 } });
validateHostInteraction(s2.interaction);
let current = s2.interaction;
let finalState = null;
for (let i = 1; i <= 5; i++) {
  const r = okCall('login.submit', {
    flow, interaction: current.id, inputs: { username: 'user1', password: 'secret123', captcha: 'ZZZZ' },
  });
  if (i < 5) {
    check(r.state === 'pending' && r.interaction, `第 ${i} 次应 pending`);
    validateHostInteraction(r.interaction);
    current = r.interaction;
  } else {
    finalState = r;
  }
}
check(finalState && finalState.state === 'failed', '连续 5 次错误应 failed');
check(finalState.message.includes('次数过多') || finalState.message.includes('连续'), '失败原因应说明尝试过多');
check(okCall('login.poll', { flow }).state === 'failed', '失败后 poll 应保持 failed');
console.log('[PASS] 连续 5 次图形验证码错误后停止并保留失败原因');

console.log(`\n全部通过：${pass} 项断言`);