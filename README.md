# SCNet Agent2API Provider Plugin

把 SCNet「计算服务」桌面端（`C:\Program Files\scnet-client\计算服务.exe`）的免费模型额度接入 Agent2API。
Rust → WASM（`wasm32-unknown-unknown`），Provider Plugin ABI v1，直接导入 ZIP 即可。

- 插件 ID：`scnet-agent2api`　provider：`scnet`　许可：AGPL-3.0-only
- 当前版本：**0.1.11**（客户端指纹 `4.4.1`）
- 最新包：`dist/scnet-agent2api-0.1.11-wasm32-unknown-unknown.zip`
  （318,738 字节，SHA256 `6f1478ab2b80bd6e19ed3a0fba777ec0e1e22d0b4c2ab8a9a69baaaad58e48a8`）
- 管理面：`https://www.scnet.cn`　模型面：`https://api.scnet.cn/api/llm/v1`（OpenAI 兼容，Bearer API Key）
- 免费额度只覆盖 **GLM-5.3-Flash**、**SCNet-Max**；其余模型上游返回 402，插件归类为 `quota_limited`。

## 功能

- **账号登录**：账号密码（交互式图形验证码）、短信验证码、API KEY、导入凭据文件。
- **额度统计**：按模型输出 `windows` / `quotaSources` / `totalLeft`，自动叠加同模型多个套餐；
  **有效但剩余 0 的套餐保留窗口**，仅剔除过期/停用；无额度模型由预检直接拦截（HTTP 402 / `quota_exhausted`）。
- **模型目录**：`/api/llm/v1/models`（需账号鉴权，`refresh_uses_account: true`），当前约 32 个模型。
- **活动签到**：每日首次续期自动领客户端活动券（幂等）；设备券按 `device_serial` 领取，缺失则跳过。
- **会话续期**：`/acx/user/users/current-user-info?includeToken=true&refresh=true`；401 用桌面令牌重建。
- 上游 gzip / deflate / brotli 响应自解；SSE 自动补 usage 帧，供 TTFT 与 tokens/s 统计。

## 四种登录

1. **账号密码登录**（methodIndex 0，交互式登录）
   - 点击登录后显示账号、密码、图形验证码（需要时）三个字段，验证码图片通过 `qr.imageDataUrl` 内联展示。
   - 4.4.1 风控链路：`isNeedCpatcha.action` → `getClientCaptcha.action`，提交时带 `captcha` / `captchaKey` 与取图 `jsessionid`。
   - 密码用客户端内置 RSA-512 公钥做 PKCS#1 v1.5 加密（`encrypted=true`），明文上限 53 字节，不落盘。
   - 服务端按需要求验证码：`isNeedCpatcha=false` 时只显示账号密码；提交后返回 `1006` 会自动刷新验证码并重新填写（连续 5 次错误结束）。
   - 错误映射：`1006` 验证码无效/过期、`1014` 账号或密码错误、`1021` 尝试过频（等 5 分钟）。
2. **短信验证码登录**（methodIndex 1，标准 sms 能力）
   - 发码 `sendDesktopClientPhoneCode.action`，校验 `loginDesktopClientByPhoneCode.action`，必须带发码时的 Cookie；
     请求 UA 为 `scnet-client/<CLIENT_VERSION>`。
   - 验证码错误 `1006`、过频 `1021`、手机号未绑定 `1022`。
3. **KEY 登录**（methodIndex 2，API 表单）
   - 填 `sk-…` API Key，导入时用 `/models` 探活；无管理面会话，用量与管理面签到不可用，对话与设备券签到正常。
4. **导入凭据文件**（methodIndex 3，支持粘贴 / 拖拽 / 多选文件）
   - 支持 `{"accessToken":"…"}`、`{"desktop_token":"…"}` / 裸令牌 → 桌面登录态重建 Cookie 会话；
     `{"api_key":"sk-…"}` / 裸 `sk-…` → KEY 登录；Agent2API 导出账号文件同样兼容。
   - 4.3.0 起的 `desktopActiveSession.encrypted` 与加密 `sessions.json` 无法由 WASM 解密，会提示改用密码 / 验证码 / KEY。

`account.normalize` 仍接受 `desktop_token` 附加通道；桌面端退出或会话轮换后该值失效，请改用其他登录方式。

## 实现要点

- 登录表单：`POST /ac/api/auth/loginDesktopClient.action`（`application/x-www-form-urlencoded`）。
- 桌面登录态：`POST /ac/api/auth/loginDesktopClientByToken.action`，重建 Cookie 与 accountId / Activity Key。
- 团队账户：`GET /acx/user/customer/group/curuser-group-list?start=0&limit=9999`，空列表按客户端流程 `account-init`；
  Leader 优先，Member 取最早加入；`accountStatus=Disable` 仅表示现金账户未开通，不拦截免费账号（issue #2）。
- 额度统计：`POST /acx/charge/account/llmapi/resource/list/statistics`（`{accountId,page,size:100}`），
  4.4.1 返回 `records` + `pages/total`，兼容旧 `list`，按 `pages` 自动翻页（上限 50 页）并解析字符串 `totalBalance`。
- Activity Key：`createActivityApiKey` 按 4.4.1 传 `{accountId}`。
- 活动券：`published/list` → `claim-and-redeem`；设备券活动码 `2kFHnfgb` / `4BORvkfC`，券码由 BIOS 序列号 AES-128-ECB 生成。
- 请求头：`source: Electron`、`version: 4.4.1`、`Accept-Encoding` 含 `br`。
- 私有状态用 `state.v1` + `account.update` CAS；登录结果写墓碑，迟到轮询可幂等重放。

## 测试

```powershell
node test-password-captcha.mjs   # 268 项断言：图形验证码交互、刷新、RSA 密文、完整落库
node test-credential-import.mjs  # 28 项断言：凭据文件 / 粘贴 / 多文件导入
node test-usage-mock.mjs partial # 额度窗口与限制器数据（也支持 zero / iso / pages / legacy）
node smoke-test.mjs              # 真机全链路（自动读取本机桌面登录态）
```

构建：

```powershell
pwsh -NoProfile -File build.ps1 -SdkPath <Agent2Providers-main/wasm/sdk>
```

## 版本记录

- **0.1.11**：修复 issue #2 —— 移除 `accountStatus=Disable` 的 403 `account_suspended` 硬拦截，避免误杀未充值免费账号；可用性交由 `config/status`、`createActivityApiKey` 与额度接口真实返回判断。
- **0.1.10**：账号密码登录改为交互式图形验证码（`isNeedCpatcha` / `getClientCaptcha`，`captchaKey` + `jsessionid`，`1006` 自动刷新重试）；禁用绕过验证码的旧静态密码表单。
- **0.1.9**：适配 4.4.1 额度统计 `records` 分页与字符串 `totalBalance`；团队账户迁移 `curuser-group-list` + `account-init`；Activity Key 传 `accountId`；`CLIENT_VERSION=4.4.1`。
- **0.1.8**：metadata 显式声明 `refresh_uses_account: true`。
- **0.1.7**：客户端指纹升 4.4.0（协议未变）。
- **0.1.6**：修复 KEY 登录恒报「请提供 API Key」（兼容 `source.payload.inputs` 表单形状，issue #1）。
- **0.1.5**：新增「导入凭据文件」登录方式（粘贴 / 拖拽 / 多文件）。
- **0.1.4** 及更早：额度 ISO 到期、官方合计、限制器/窗口保留、短信协议修复等。

## 目录与发布

- `src/lib.rs`　插件实现；`pack.json` / `wasm.json`　清单；`dist/scnet.wasm`　构建产物；`dist/*.zip`　发布包
- 历史发布包保留在 GitHub / Gitee Releases；仓库仅保留当前版本 ZIP。
- GitHub：<https://github.com/1720609125/scnet-agent2api>
- Gitee：<https://gitee.com/agentmax/scnet-agent2api>
- 自定义插件源 catalog：<https://gitee.com/agentmax/agent2api-plugin-source/raw/master/catalog.json>