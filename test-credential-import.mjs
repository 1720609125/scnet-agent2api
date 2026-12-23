// test-credential-import.mjs — 离线验证「导入凭据文件」登录方式
// 用法：node test-credential-import.mjs
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const wasmPath = path.join('dist', 'scnet.wasm');
const wasmBytes = fs.readFileSync(wasmPath);

const account = {
  id: 'acc-test', provider: 'scnet', identity: '',
  name: '测试账号', public: {}, secret: {},
};
const stateStore = new Map();
const streams = new Map();
let httpSeq = 0;
const seenUrls = [];

const ok = (data, extra = {}) => Buffer.from(JSON.stringify({ code: 0, data, ...extra }), 'utf8');

function hostDispatch(method, params) {
  switch (method) {
    case 'clock.now': return Date.now();
    case 'account.get': return account;
    case 'account.update': account.secret = params.secret; account.public = params.public; return { updated: true };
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
      let body; let status = 200; let headers = { 'content-type': 'application/json' };
      const key = String(params.headers?.authorization || params.headers?.Authorization || '');
      if (url.includes('/llm/v1/models')) {
        if (key.includes('sk-bad')) {
          status = 401; body = Buffer.from('{"error":"invalid key"}', 'utf8');
        } else {
          body = Buffer.from(JSON.stringify({ data: [{ id: 'GLM-5.3-Flash' }] }), 'utf8');
        }
      } else if (url.includes('loginDesktopClientByToken.action') || url.includes('loginDesktopClient.action')) {
        headers['set-cookie'] = 'SESSION=mock-session; Path=/';
        body = ok({ token: 'tk-mock' });
      } else if (url.includes('current-user-info')) {
        body = ok({ accessToken: 'tk-mock', id: 'u-1', userName: 'tester' });
      } else if (url.includes('curuser-group-list')) {
        body = ok([{ accountId: 'acct-1', groupId: 'grp-1', isGroupLeader: 'Leader', accountStatus: 'Normal' }]);
      } else if (url.includes('curuser-group-names')) {
        body = ok([{ accountId: 'acct-1', groupId: 'grp-1', groupRole: 'Leader' }]);
      } else if (url.includes('config/status')) {
        body = ok({ modelServiceEnabled: 1 });
      } else if (url.includes('createActivityApiKey')) {
        body = ok({ apiKey: 'sk-activity-mock' });
      } else if (url.includes('/llm/v1/usage')) {
        body = Buffer.from('{}', 'utf8');
      } else {
        status = 404; body = Buffer.from('{}', 'utf8');
      }
      const id = 'h' + (++httpSeq);
      streams.set(id, { body, offset: 0 });
      const headersRaw = Object.entries(headers);
      return { status, headers, headers_raw: headersRaw, id };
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
function expectError(label, method, params, mustInclude) {
  const r = callPlugin(method, params);
  if (!r.error) throw new Error(`[${label}] 应当报错却成功了: ` + JSON.stringify(r.result));
  if (mustInclude && !String(r.error.message).includes(mustInclude)) {
    throw new Error(`[${label}] 报错文案不含「${mustInclude}」: ` + r.error.message);
  }
  return r.error.message;
}

let pass = 0;
const check = (cond, msg) => { if (!cond) throw new Error('断言失败: ' + msg); pass++; };

// ---------- 1. 页签声明 ----------
const methodsZh = okCall('admin.action', { action: 'auth.methods', payload: { locale: 'zh-CN' } });
const listZh = Array.isArray(methodsZh) ? methodsZh : methodsZh.methods;
check(listZh.length === 4, '应有 4 个登录方式，实际 ' + listZh.length);
const imp = listZh.find((m) => m.methodIndex === 3);
check(!!imp, '缺少 methodIndex 3');
check(imp.file && imp.file.field === 'credentialJson', 'file.field 应为 credentialJson');
check(imp.file.accept === '.json,.txt,.info,.bin,.dsh', 'file.accept 不对: ' + imp.file.accept);
check(imp.file.maxBytes === 262144, 'maxBytes 应为 262144');
check(imp.label === '导入凭据文件', '中文标签不对: ' + imp.label);
check(imp.prompts?.[0]?.key === 'credentialJson' && imp.prompts[0].type === 'text', 'prompts 声明不对');
console.log('[PASS] zh-CN 页签：4 个方式，methodIndex 3 = 导入凭据文件（文件域 credentialJson）');

const methodsEn = okCall('admin.action', { action: 'auth.methods', payload: { locale: 'en' } });
const impEn = (Array.isArray(methodsEn) ? methodsEn : methodsEn.methods).find((m) => m.methodIndex === 3);
check(/import credential file/i.test(impEn.label), 'en 标签不对: ' + impEn.label);
const methodsTw = okCall('admin.action', { action: 'auth.methods', payload: { locale: 'zh-Hant' } });
const impTw = (Array.isArray(methodsTw) ? methodsTw : methodsTw.methods).find((m) => m.methodIndex === 3);
check(impTw.label === '匯入憑據檔案', 'zh-Hant 标签不对: ' + impTw.label);
console.log('[PASS] 本地化标签：en =', impEn.label, '/ zh-Hant =', impTw.label);

// ---------- 2. 文件导入：Agent2API 导出 JSON（带 api_key） ----------
const exportJson = JSON.stringify({
  provider: 'scnet', name: '导出账号',
  secret: { access_token: 'tok-abc', api_key: 'sk-mock', device_serial: 'SN-1' },
});
let res = okCall('account.normalize', {
  name: '导入-1', source: { kind: 'file_text', content: exportJson, file_name: 'scnet-1.json' },
});
check(res.secret?.api_key === 'sk-mock', 'api_key 未落库');
check(res.secret?.device_serial === 'SN-1', 'device_serial 未落库');
check(seenUrls.some((u) => u.includes('/llm/v1/models')), 'KEY 登录未探活 /models');
console.log('[PASS] 文件导入（带 api_key）→ KEY 登录，device_serial 一并识别');

// ---------- 3. 文件导入：只有 accessToken → 桌面登录态 ----------
seenUrls.length = 0;
res = okCall('account.normalize', {
  name: '导入-2', source: { kind: 'file_text', content: JSON.stringify({ accessToken: 'tok-from-file' }) },
});
check(seenUrls.some((u) => u.includes('loginDesktopClientByToken.action')), '未走桌面令牌登录');
check(seenUrls.some((u) => u.includes('curuser-group-list?start=0&limit=9999')), '未走 4.4.1 团队列表接口');
check(res.secret?.access_token === 'tk-mock', 'access_token 未更新: ' + res.secret?.access_token);
check(res.secret?.cookies?.SESSION === 'SESSION=mock-session', 'Cookie 未回填');
check(res.secret?.account_id === 'acct-1', 'account_id 未补齐');
console.log('[PASS] 文件导入（accessToken）→ 桌面登录态，会话 Cookie / accountId 补齐');

// ---------- 4. 粘贴导入：纯文本 sk- / 纯令牌 ----------
res = okCall('account.normalize', {
  payload: { methodIndex: 3, inputs: { credentialJson: '  sk-plain-key  ' } },
});
check(res.secret?.api_key === 'sk-plain-key', '粘贴 sk- 未当 API Key');
res = okCall('account.normalize', {
  payload: { methodIndex: 3, inputs: { credentialJson: 'dt-plain-token' } },
});
check(res.secret?.access_token === 'tk-mock', '粘贴纯令牌未当桌面令牌');
console.log('[PASS] 粘贴：sk- 走 API Key，其它当桌面令牌');

// ---------- 5. 多文件：每份独立提交（宿主逐份 POST） ----------
res = okCall('account.normalize', {
  name: '批量-2', payload: { authFileContent: JSON.stringify({ api_key: 'sk-second' }) },
});
check(res.secret?.api_key === 'sk-second', '批量第 2 份未生效');
console.log('[PASS] 多文件逐份导入（第 2 份 authFileContent）');

// ---------- 5b. 常驻表单（issue #1）：Agent2API 3.6.9 的 NormalizeInput 形状 ----------
const hostForm = { provider: 'scnet', methodIndex: 2, inputs: { api_key: 'sk-host-form', device_serial: 'SN-77' } };
res = okCall('account.normalize', { name: '我的 Key', source: { kind: 'manual', payload: hostForm } });
check(res.secret?.api_key === 'sk-host-form', 'issue#1: source.payload.inputs.api_key 未识别');
check(res.secret?.device_serial === 'SN-77', 'issue#1: device_serial 未识别');
res = okCall('account.normalize', { inputs: { apiKey: 'sk-top-inputs' } });
check(res.secret?.api_key === 'sk-top-inputs', '顶层 inputs.apiKey 未识别');
res = okCall('account.normalize', { source: { kind: 'manual', payload: { api_key: 'sk-flat' } } });
check(res.secret?.api_key === 'sk-flat', '平铺 payload.api_key 未识别');
res = okCall('account.normalize', { secret: { api_key: 'sk-legacy-secret' } });
check(res.secret?.api_key === 'sk-legacy-secret', '旧信封 secret.api_key 回归');
res = okCall('account.normalize', { source: { kind: 'manual', payload: { inputs: { desktop_token: 'dt-inputs' } } } });
check(res.secret?.access_token === 'tk-mock', 'inputs.desktop_token 未走桌面登录');
console.log('[PASS] issue #1：KEY 表单经 source.payload.inputs 正常落库（含 device_serial）；顶层/平铺/旧信封/desktop_token 均可用');

// ---------- 6. 错误分支 ----------
expectError('加密 config.json', 'account.normalize',
  { source: { kind: 'file_text', content: '{"desktopActiveSession":{"encrypted":"local:xxx"}}' } },
  'AES-256-GCM');
expectError('坏 JSON', 'account.normalize', { source: { kind: 'file_text', content: '{oops' } }, '格式无效');
expectError('没字段', 'account.normalize', { source: { kind: 'file_text', content: '{"foo":"bar"}' } }, '找不到');
expectError('空内容', 'account.normalize', { source: { kind: 'file_text', content: '   ' } }, '请提供');
expectError('坏 KEY', 'account.normalize', { source: { kind: 'file_text', content: 'sk-bad' } }, 'API Key 无效');
console.log('[PASS] 错误分支：加密会话 / 坏 JSON / 缺字段 / 空内容 / 无效 Key 均有明确报错');

// ---------- 7. 原有方式不受影响 ----------
const manual = methodsZh;
const pwd = (Array.isArray(manual) ? manual : manual.methods).find((m) => m.methodIndex === 0);
check(!pwd.file, '密码方式不应带 file 声明');
check(okCall('ping', {}) === true, 'ping 异常');
console.log('[PASS] 原有登录方式未被改动');

console.log(`\n全部通过：${pass} 项断言`);