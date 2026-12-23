// test-usage-mock.mjs — 离线验证 usage.query 形状（不依赖真实管理面会话）
// 用法：node test-usage-mock.mjs [zero|iso]
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

const MODE = process.argv[2] || 'partial';
const ZERO = MODE === 'zero';
const ISO = MODE === 'iso';
const LEGACY = MODE === 'legacy';
const PAGES = MODE === 'pages';
const wasmPath = path.join('dist', 'scnet.wasm');
const wasmBytes = fs.readFileSync(wasmPath);
const now = Date.now();
const HOUR = 3600_000;
// 北京时间无时区后缀的 ISO（4.3.0 上游格式）
const isoBJ = (t) => new Date(t + 8 * HOUR).toISOString().slice(0, 19);
const ISO_EXPIRED = isoBJ(now - 2 * HOUR);
const ISO_VALID = isoBJ(now + 30 * 24 * HOUR);
const ISO_VALID_UTC = new Date(now + 30 * 24 * HOUR).toISOString().slice(0, 19) + 'Z';

const list = ZERO
  ? [
      { resourceId: 'GLM-5.3-Flash', purchaseCount: 10_000_000, balance: 0, status: 'enable', expireTime: now + 30 * 24 * HOUR },
      { resourceId: 'SCNet-Max', purchaseCount: 5_000_000, balance: 0, status: 'enable', expireTime: now + 30 * 24 * HOUR },
      { resourceId: 'SCNet-Max', purchaseCount: 5_000_000, balance: 0, status: 'enable', expireTime: now + 30 * 24 * HOUR },
    ]
  : ISO
  ? [
      // 已过期（ISO 字符串）：必须剔除
      { resourceId: 'GLM-5.3-Flash', purchaseCount: 5_000_000, balance: 1_000_000, status: 'enable', expireTime: ISO_EXPIRED },
      // 有效但 0（ISO）：保留，expiresAt 要解析出来
      { resourceId: 'GLM-5.3-Flash', purchaseCount: 10_000_000, balance: 0, status: 'enable', expireTime: ISO_VALID },
      // 有效（ISO 带 Z）：保留
      { resourceId: 'SCNet-Max', purchaseCount: 200, balance: 100, status: 'enable', expireTime: ISO_VALID_UTC },
      // 有效（旧数值秒）：混合格式仍兼容
      { resourceId: 'SCNet-Max', purchaseCount: 300, balance: 200, status: 'enable', expireTime: Math.floor((now + 30 * 24 * HOUR) / 1000) },
    ]
  : [
      // 已过期套餐：必须被剔除（否则 limit 会是 15,000,000）
      { resourceId: 'GLM-5.3-Flash', purchaseCount: 5_000_000, balance: 1_000_000, status: 'enable', expireTime: now - 2 * HOUR },
      // 有效但已用尽（0）：必须保留
      { resourceId: 'GLM-5.3-Flash', purchaseCount: 10_000_000, balance: 0, status: 'enable', expireTime: now + 30 * 24 * HOUR },
      // 有额度
      { resourceId: 'SCNet-Max', purchaseCount: 200, balance: 100, status: 'enable', expireTime: now + 30 * 24 * HOUR },
      { resourceId: 'SCNet-Max', purchaseCount: 300, balance: 200, status: 'enable', expireTime: now + 30 * 24 * HOUR },
      // 已停用：必须被剔除
      { resourceId: 'Dead-Model', purchaseCount: 1, balance: 1, status: 'disable', expireTime: now + 30 * 24 * HOUR },
    ];

const account = {
  id: 'acc-test', provider: 'scnet', identity: 'scnet-test',
  name: '测试账号',
  public: { name: '测试账号' },
  secret: { access_token: 'test-token', account_id: 'acc-1', api_key: 'sk-test', login_kind: 'password', expires_at: now + 24 * HOUR },
};

const stateStore = new Map();
const streams = new Map();
let httpSeq = 0;
let statsCalls = 0;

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
      let body;
      let status = 200;
      if (url.includes('/resource/list/statistics')) {
        statsCalls++;
        const total = ZERO ? '0' : '300';
        let data;
        if (LEGACY) {
          data = { list };
        } else if (PAGES) {
          const half = Math.ceil(list.length / 2);
          const records = statsCalls === 1 ? list.slice(0, half) : list.slice(half);
          data = { records, total: list.length, pages: 2, totalBalance: total, totalPurchaseCount: '10000500', totalUsed: '10000200' };
        } else {
          data = { records: list, total: list.length, pages: 1, totalBalance: total, totalPurchaseCount: '10000500', totalUsed: '10000200' };
        }
        body = Buffer.from(JSON.stringify({ code: 0, data }), 'utf8');
      } else {
        status = 404;
        body = Buffer.from('{}', 'utf8');
      }
      const id = 'h' + (++httpSeq);
      streams.set(id, { body, offset: 0 });
      return { status, headers: { 'content-type': 'application/json' }, id };
    }
    case 'http.read': {
      const s = streams.get(params.id);
      if (s.offset >= s.body.length) return { done: true };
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

const usage = callPlugin('usage.query', {});
console.log(JSON.stringify(usage, null, 2));

const byKey = Object.fromEntries((usage.windows || []).map((w) => [w.key, w]));
const src = Object.fromEntries((usage.quotaSources || []).map((s) => [s.id, s]));

if (ZERO) {
  if (usage.totalLeft !== 0) throw new Error('全部为 0 时 totalLeft 必须是 0，实际 ' + usage.totalLeft);
  if ((usage.windows || []).length !== 2) throw new Error('两个有效模型都要保留窗口，实际 ' + (usage.windows || []).length);
  if (!src['GLM-5.3-Flash'] || !src['SCNet-Max']) throw new Error('quotaSources 缺模型');
  console.log('\n[PASS] 全零场景（records + 字符串 totalBalance）：窗口保留、totalLeft=0（限制器可判「账号已跳过」）');
} else if (PAGES) {
  if (statsCalls !== 2) throw new Error('4.4.1 分页未拉完：statsCalls=' + statsCalls);
  if (!byKey['GLM-5.3-Flash']) throw new Error('分页后的 0 额度有效模型被隐藏');
  if (!byKey['SCNet-Max'] || byKey['SCNet-Max'].limit !== 500) throw new Error('跨页叠加不对，limit=' + byKey['SCNet-Max']?.limit);
  if (byKey['Dead-Model']) throw new Error('disable 套餐没剔除');
  if (usage.totalLeft !== 300) throw new Error('totalLeft 应为字符串 totalBalance=300，实际 ' + usage.totalLeft);
  console.log('\n[PASS] 4.4.1 分页场景：records 两页合并、过期/停用剔除、0 额度保留');
} else if (LEGACY) {
  if (!byKey['GLM-5.3-Flash'] || byKey['GLM-5.3-Flash'].remaining !== 0) throw new Error('旧 list 响应兼容异常');
  if (!byKey['SCNet-Max'] || byKey['SCNet-Max'].limit !== 500) throw new Error('旧 list 响应叠加不对');
  if (byKey['Dead-Model']) throw new Error('disable 套餐没剔除');
  console.log('\n[PASS] 旧 list 响应兼容：窗口与叠加保持正确');
} else if (ISO) {
  if (!byKey['GLM-5.3-Flash']) throw new Error('0 额度的有效模型被隐藏了');
  if (byKey['GLM-5.3-Flash'].limit !== 10_000_000) throw new Error('ISO 过期套餐没剔除，limit=' + byKey['GLM-5.3-Flash'].limit);
  if (byKey['GLM-5.3-Flash'].remaining !== 0) throw new Error('remaining 应为 0');
  if (!byKey['SCNet-Max'] || byKey['SCNet-Max'].limit !== 500) throw new Error('ISO+数值混合叠加不对，limit=' + byKey['SCNet-Max']?.limit);
  if (usage.totalLeft !== 300) throw new Error('totalLeft 应采用官方 totalBalance=300，实际 ' + usage.totalLeft);
  const expectMs = Date.parse(ISO_VALID + '+08:00');
  if (src['GLM-5.3-Flash']?.expiresAt !== expectMs) throw new Error('ISO expiresAt 解析不对: ' + src['GLM-5.3-Flash']?.expiresAt + ' ≠ ' + expectMs);
  if (!src['SCNet-Max']?.expiresAt) throw new Error('ISO/Z 与数值秒的 expiresAt 缺失');
  console.log('\n[PASS] ISO 场景：过期剔除、0 额度保留、expiresAt 解析、官方 totalBalance 采用');
} else {
  if (!byKey['GLM-5.3-Flash']) throw new Error('0 额度的有效模型被隐藏了');
  if (byKey['GLM-5.3-Flash'].limit !== 10_000_000) throw new Error('过期套餐没剔除，limit=' + byKey['GLM-5.3-Flash'].limit);
  if (byKey['GLM-5.3-Flash'].remaining !== 0) throw new Error('remaining 应为 0');
  if (!byKey['SCNet-Max'] || byKey['SCNet-Max'].limit !== 500) throw new Error('多套餐叠加不对');
  if (byKey['Dead-Model']) throw new Error('disable 套餐没剔除');
  if (usage.totalLeft !== 300) throw new Error('totalLeft 应为 300，实际 ' + usage.totalLeft);
  if (!src['GLM-5.3-Flash'] || src['GLM-5.3-Flash'].remaining !== 0) throw new Error('quotaSources 分模型数据不对');
  if (src['GLM-5.3-Flash'].total !== 10_000_000) throw new Error('quotaSources.total 不对');
  console.log('\n[PASS] 部分模型 0 额度：窗口与 quotaSources 都保留，过期/停用已剔除');
}
