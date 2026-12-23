# SCNet Agent2API Provider Plugin（超算互联网 / 曙光「计算服务」桌面端）

把 `C:\Program Files\scnet-client\计算服务.exe`（Electron 客户端）的免费模型额度接进 Agent2API。
Rust → WASM（`wasm32-unknown-unknown`），标准 Provider Plugin ABI v1，可直接在 Agent2API 里导入 ZIP。

- 插件 ID：`scnet-agent2api`　provider：`scnet`　版本：**0.1.9**（当前）　许可：AGPL-3.0-only
  （包 id 原为 `agent2api-wasm-scnet`；因社区收录清单禁止占用官方前缀 `agent2api-wasm-`，发布版改为现 id；provider id 不变，账号不受影响）
- 管理面：`https://www.scnet.cn`（`Token:` 头 + 会话 Cookie）
- 模型面：`https://api.scnet.cn/api/llm/v1`（`Authorization: Bearer <apiKey>`）
- 免费额度只覆盖 **GLM-5.3-Flash** 与 **SCNet-Max**；其余模型上游返回 402 Insufficient Balance，插件归类为 `quota_limited`。

## 导入

Agent2API → 插件 → 导入本地 ZIP：
`dist/scnet-agent2api-0.1.9-wasm32-unknown-unknown.zip`（314,906 字节，SHA256 `04072aed5de5e8abaff58883e0d767d92e6466b75e915d09ebe817df9968a78e`）
（包内 pack.json / wasm.json 均无 BOM、无重复键，严格 JSON 解析通过。）

## 四种登录（与桌面端同协议）

1. **账号密码登录 —— 常驻内联表单，不隐藏**（methodIndex 0，`type: api` + `prompts`）
   - 采用官方范例（astudio / autoclaw / atomcode）的内联表单形状：账号、密码两个输入框**直接显示在登录面板上**，
     填完提交即走 `account.normalize`（`source.kind=manual` / `payload.inputs`），**没有"按钮→弹层"二次交互**。
   - 接口 `/ac/api/auth/loginDesktopClient.action`，**表单编码**（JSON 提交会报 1003 params not enough）。
   - 密码用客户端内置 RSA-512 公钥（SPKI）做 PKCS#1 v1.5 加密后 base64，`encrypted=true`；明文上限 53 字节。
   - 密码只在内存中加密提交，不落盘；登录失败信息会做密码脱敏；空账号/空密码在插件侧直接报"请填写账号与密码"。
2. **短信验证码登录**（methodIndex 1，标准 sms 能力 + `admin.action` 双入口）
   - 发码 `/ac/api/auth/sendDesktopClientPhoneCode.action{phoneNum}`；
   - 校验 `/ac/api/auth/loginDesktopClientByPhoneCode.action{messageCode,…}`，**必须带上发码那一步的 Set-Cookie**（插件用登录态快照保存 Cookie jar）。
   - 宿主受控任务入口 `admin.action`（action=`login.sms.send` / `login.sms.verify`，参数在 `payload`）与顶层方法同时支持；结果写墓碑，迟到查询幂等重放。
   - **服务端已恢复，根因是客户端版本校验**：发码/登录请求的 `User-Agent` 必须是 `scnet-client/<客户端版本>`，
     旧版号（4.1.2）会被服务端直接判 `1016 sending message code failed`。0.1.2 起与常量 `CLIENT_VERSION` 同源（0.1.7 起为 **4.4.0**，0.1.9 起为 **4.4.1**），
     发码请求头也只保留 `content-type` + `User-Agent`（实测多加 `source/version/accept` 反而 1016）。
     4.3.0 实测服务端版本闸已放开（4.2.3 / 4.3.0 / 无版本 UA 均走到凭证校验），指纹仍跟随最新客户端。
   - 实测（2026-12-09，真实绑定手机号）：`UA scnet-client/4.2.3` → `code=0 success`、短信到达并返回 ticket；
     `UA scnet-client/4.1.2`、axios UA、带 `+86` 前缀、带 `sensors_anon_id` 的变体均为 1016（见 `probe-sms2.mjs`）。
   - 验证码校验补 `sensors_anon_id`（随机 32 位 hex）+ `isSevenDaysValidity=true`，与桌面端 `phoneLogin` 同参。
   - 错误归因细化：`1006` 验证码无效/过期、`1021` 请求过于频繁（5 分钟）、`1022` 手机号未绑定账号、`1016` 其余发码失败。
   - 端到端实测（2026-12-09，0.1.2）：发码 → 收码 → `login.sms.verify` 一次通过，签出 `accessToken` / `accountId` / `api_key`
     （登录账号 `l52805817`，手机号绑定账号与桌面端当前登录账号可能不同）；随后 `usage.query` 正常返回
     GLM-5.3-Flash 99.26%、SCNet-Max（2 个套餐叠加）4.67%，`claim.status` 显示两枚客户端活动券均已领取。
   - **返回值合同（宿主校验）**：`login.sms.verify` 成功必须**直接返回账号对象**（`identity` / `public` / `secret` 在顶层），
     失败用 `Err` 抛出；绝不要包成 `{"state":"done","account":{…}}`，否则宿主报
     「插件必须返回稳定、非空的账号身份」（校验点：`plugin_host/wasm/host.rs` 的 `validate_identity`）。
3. **KEY 登录**（methodIndex 2，api 表单）
   - 直接填 `sk-…` API Key（管理面「API Key」页或桌面端同款 Activity Key）。
   - 导入时用 `/models` 校验有效性；KEY 登录没有管理面会话，用量/管理面签到不可用（面板会给出提示），对话与设备券签到不受影响。

4. **导入凭据文件**（methodIndex 3，`type: api` + `file` 声明，0.1.5 起）
   - 登录面板出现「导入凭据文件」页签：可**粘贴凭据 JSON**、**拖拽文件**、**一次多选多个文件**（每个文件建一个账号，宿主按份逐次提交）。
   - 声明形状（宿主 `effectiveCredentialFile()` 识别）：`file: { field: "credentialJson", accept: ".json,.txt,.info,.bin,.dsh", maxBytes: 262144, binary: false }`；
     标签按 `payload.locale` 本地化（en / ja / ko / pt-BR / zh-Hant，其余中文）。
   - 支持的凭据文件形态（依次尝试）：
     - `{"accessToken":"…"}`（4.3.0 之前的明文桌面登录态）或 `{"desktop_token":"…"}` / 裸令牌文本 → 走桌面登录态，重建 Cookie 会话并补齐 accountId / Activity Key；
     - `{"api_key":"sk-…"}` / 裸 `sk-…` 文本 → 走 KEY 登录（`/models` 探活）；
     - Agent2API 导出的账号文件（`{"provider":"scnet","secret":{…}}`）→ 递归取 `accessToken` / `api_key` / `device_serial`，命中哪个走哪条；
     - 纯文本非 `sk-` 开头 → 按桌面令牌处理。
   - 明确拒绝的两类（报错文案自带下一步指引）：
     `{"desktopActiveSession":{"encrypted":"local:…"}}`（4.3.0 加密 config.json，密钥绑定本机 userData 路径，WASM 侧无法解密）→ 提示改用密码 / 验证码 / API Key；
     桌面端加密 `sessions.json`（`iv`/`tag`/`data` 三字段）同理。
   - 宿主通道差异（已按宿主源码核对）：单文件提交时文本落在 `authFileContent` → 插件侧收到 `source.kind = "file_text"` + `content`；
     粘贴与非文件方法落在 `payload.inputs.credentialJson`。两条通道都已覆盖，`credential_text()` 依次探测。

附加通道：`account.normalize` 也接受 `desktop_token`（桌面端登录态 accessToken），
走 `/ac/api/auth/loginDesktopClientByToken.action` 重建 Cookie 会话后自动补齐 accountId / groupId / Activity Key，
等价于"复用桌面端已登录状态"，免输密码。**4.3.0 起桌面端不再明文存 accessToken**：
`%APPDATA%\scnet-client\config.json` 改为 `desktopActiveSession.encrypted`（`local:` + base64 的 AES-256-GCM 密文，
密钥 = SHA256(JSON.stringify(["desktop-account/local-v1", userData 目录, baseUrl, userId]))，
blob = iv[12] + authTag[16] + 密文）；`smoke-test.mjs` 已内置解密取 token。
注意桌面端退出登录/会话轮换会清空该字段，此时请用密码或 KEY。

会话续期：`/acx/user/users/current-user-info?includeToken=true&refresh=true`；401 时用 desktopToken 重建；
账号 secret 更新走宿主 `account.update` CAS，避免并发覆盖。

## 活动自动签到（已实现并真机验证）

桌面端并没有"签到按钮"，它的"活动"= **活动券领取/兑换**，插件完全对齐：

1. `POST /acx/operation/market/activity/published/list`（`activityType=clientActivity, status=enable`）
   → 逐条 `POST /acx/market/coupon/claim-and-redeem {activityCode}`。
   **注意：券接口要的 activityCode 是列表里的 `marketActivityId`**（如 `8pL1aTrZ` = 「客户端每日领取Token活动」）。
2. 设备券：`2kFHnfgb`（券码 = AES-128-ECB/Pkcs7/base64(设备序列号, key=`1234567890abcdef`)）与 `4BORvkfC`（空券码），
   走 `POST /acx/market/coupon/activity/redeem`；每设备每账号只领一次（secret 里 `redeemed` 标记）。
   序列号与桌面端 `app.get-serial-number` 同源：`(Get-CimInstance Win32_BIOS).SerialNumber`。
   WASM 拿不到本机序列号时可在账号附加字段 `device_serial` 手填；不填则跳过设备券、不影响每日活动。

触发时机：`checkin.rolling.v1` 能力 + 每天（北京时区）**首次 token 续期自动跑一次**，失败不阻断对话；
宿主入口 `checkin.claim`（执行）与 `claim.status`（只读预览，无领取副作用）；原 `checkin` 入口保留。

真机结果（2026-12-08）：
- 每日 Token 活动当天桌面端 00:48 已领过 → 插件重复领取返回 `MARKET030037 您已试用过此商品` → 记为 skipped（正确幂等行为），次日自动再领。
- 设备券两枚当前服务端返回 `1001`（活动不可用；桌面端 redeem-status 同样 status=0 从未领到）→ 记 skipped 并不标记已领，日后活动恢复会自动重试。

## 用量与速度

- `usage.query` → 宿主标准 `windows` 形状，**逐模型**输出（无「套餐合计」窗口）：同一模型的多个免费套餐自动叠加
  （`limit=ΣpurchaseCount`、`remaining=Σbalance`）。**有效套餐一律建窗口，剩 0 也保留**，只剔除已停用/已过期的；
  另附 `quotaSources`（id=模型 id，限制器可按模型精确判定）与顶层 `totalLeft`（合计剩余，供「全部模型」条件使用）。
- 对话请求自动补 `stream_options.include_usage`，SSE 末尾 usage 帧含 `prompt_tokens / completion_tokens / prompt_tokens_details.cached_tokens`，
  面板据此可算 TTFT 与 tokens/s（cached_tokens 即 prompt 缓存命中数）。
- 上游 gzip/deflate/**brotli** 响应由插件自解（整包与 SSE 流式两条路径），响应头不区分大小写取值，头缺失时按魔数兜底。

## 0.1.9：适配 SCNet 客户端 4.4.1（额度统计改版 + 团队账户新接口）

桌面端升到 4.4.1（commit `02b8f6e`）后核对 `app.asar` 并用真机验证，发现两处会影响插件功能的协议变化：

- **额度统计响应改版（关键）**：`/acx/charge/account/llmapi/resource/list/statistics` 4.4.1 起返回
  `records` + `pages/total`（旧版为 `list`），并带官方合计 `totalBalance`（实测为字符串数值）。0.1.8 只读 `data.list`，
  导致 4.4.1 下 `usage.query` 的 `windows`/`quotaSources` 全空、`totalLeft=0`，限制器与额度面板失效。
  0.1.9 改为请求 `{accountId,page,size:100}`，优先读 `records`、兼容旧 `list`，按 `pages` 自动翻页（上限 50 页）合并，
  并用官方 `totalBalance`（字符串/数字均可）作 `totalLeft`。有效但剩余 0 的套餐仍保留窗口。
- **团队账户接口迁移**：`curuser-group-names` → `GET /acx/user/customer/group/curuser-group-list?start=0&limit=9999`；
  空列表时按客户端流程 `POST /acx/user/accounts/account-init` 后重拉（旧端点作兜底）。
  选号逻辑对齐客户端：Leader 优先；无 Leader 时 Member ≥2 取 `joinTime` 最早者，否则取首个；`accountStatus=Disable`
  返回停用提示（`account_suspended`）。
- **Activity Key**：`createActivityApiKey` 按 4.4.1 客户端改为 JSON 体 `{accountId}`；`CLIENT_VERSION` 升 **4.4.1**。
- 真机冒烟（2026-12-24）：`usage.query` 恢复两条窗口 —— `SCNet-Max（7 个套餐叠加）` 剩 109,363,301 / 210,000,000，
  `GLM-5.3-Flash` 剩 0 / 100,000,000 仍保留；`totalLeft=109363301`；预检正确拦截无额度模型；
  32 模型、流式对话 200、签到幂等、四种登录方式全部通过。离线 `test-credential-import.mjs`（28 项）与
  `test-usage-mock.mjs [partial|zero|iso|pages|legacy]` 全 PASS。

## 0.1.8：metadata 显式声明 `refresh_uses_account: true`

- 在 `metadata().capabilities` 中显式加上 `"refresh_uses_account": true`（此前省略该字段，靠宿主契约库 `agent2api-provider-protocol` 的 `#[serde(default = "yes")]` 兜底为 true；显式声明避免依赖隐式默认值，语义更明确）。
- 语义：SCNet `/api/llm/v1/models` 需要 `Authorization: Bearer <API Key>`（无鉴权实测 HTTP 400），`models.refresh` 必须带账号；声明后宿主全局/定时目录刷新会自动挑维护账号传入（`maintenance_accounts_for_provider`），无账号时保留兜底模型清单并提示「没有可用账号」。
- 仅 metadata 增加一字段，其余代码与 0.1.7 完全一致；真机冒烟 + 离线回归全 PASS（init 输出能力含 `refresh_uses_account: true`）。

## 0.1.7：客户端指纹升 4.4.0（协议未变）

桌面端 4.4.0（commit `372988c`）升级后逐项核对 `app.asar`（主进程 + 渲染层）并用真机冒烟验证：**协议零变化**。
- 未变：登录/短信/Token 四个 `/ac/api/auth/*` 端点与表单字段、`/acx/user/users/current-user-info?includeToken=true&refresh=true`、
  `/acx/user/users/cluster-user-detail`、API Key 四个 `/acx/llm/api-key/*` 端点与 `scnet-client-member-{userId}` 命名、
  额度统计 `/acx/charge/account/llmapi/resource/list/statistics`、活动/券 `/acx/operation/market/activity/published/list`、
  `/acx/market/coupon/claim-and-redeem`、`/acx/market/coupon/activity/redeem`、`/acx/market/coupon/redeem-status`、
  设备券活动码 `2kFHnfgb` / `4BORvkfC` 与 AES-128-ECB 密钥 `1234567890abcdef`、桌面会话加密 `desktop-account/local-v1`（AES-256-GCM）、
  管理面请求头 `source: Electron` + `version: app.getVersion()`、模型面 `https://api.scnet.cn/api/llm/v1/`（Bearer KEY，OpenAI 兼容）。
- 唯一变化：客户端版本号 4.3.0 → **4.4.0**（4.4.0 发布说明为「智能 UI 上线」，未提协议改动）。
  `CLIENT_VERSION` 跟进到 `4.4.0`（`version` 请求头与表单 `User-Agent: scnet-client/4.4.0` 同源），其余代码零改动。
- 实测：0.1.6（指纹 4.3.0）旧包当前仍能跑通（服务端版本闸未收紧）；0.1.7（指纹 4.4.0）真机冒烟全绿：
  桌面会话解密登录 → 32 模型 → 2 个额度窗口（SCNet-Max 7 套餐叠加剩 178,635,983；GLM-5.3-Flash 剩 0 保留）→
  签到幂等 skipped → SCNet-Max 流式 200 + usage 帧 → GLM-5.4 预检拦截 → 402 归类 → 4 个登录方式。
  离线回归 `test-credential-import.mjs`（27 项）与 `test-usage-mock.mjs [partial|zero|iso]` 全 PASS。

## 0.1.6：修复 KEY 登录恒报「请提供 API Key」（issue #1）

问题：Agent2API 3.6.9 的 `account.normalize` 传 `NormalizeInput { source: { kind: "manual", payload: <整份表单> } }`，
表单字段在 `source.payload.inputs`；而 `api_key` / `device_serial` / `desktop_token` 只从 `secret` / `payload.secret` / `pluginSecret` 信封读，
拿到空值后直接报「请提供 API Key」（密码登录走 `inputs` 所以不受影响）。

修复：新增 `field()` 取值优先级 `inputs`（`source.payload.inputs` → `payload.inputs` → 顶层 `inputs`）→ 旧信封 `secret_in`
→ `source.payload` 平铺 → `payload` 平铺 → 顶层；`api_key`（含 `apiKey`/`key`/`llm_api_key`/`llmApiKey`）、
`device_serial`、`desktop_token`（含 `desktopToken`/`accessToken`/`access_token`）三组字段同修，旧信封兼容不变。

- 离线回归 `test-credential-import.mjs` 扩到 27 项断言：新增 3.6.9 真实表单形状（`source.payload.inputs`）、顶层 `inputs.apiKey`、
  平铺 `payload.api_key`、旧信封 `secret.api_key` 回归、`inputs.desktop_token`。
- `smoke-test.mjs` 新增 `A2A_FORCE_KEY=1`（桌面会话过期时改用客户端 KEY 跑真链路）；KEY 模式自动跳过依赖管理面 `usage.windows` 的预检用例。
- 真机 KEY 冒烟通过：32 模型 → 签到幂等 skipped → SCNet-Max 流式 200 + usage 帧 → 402 归类 → 4 个登录方式。

## 0.1.5：新增「导入凭据文件」登录方式

登录面板新增第 4 个页签（methodIndex 3），与客户端内置 provider 同形：粘贴 / 拖拽 / 多选文件，
每个文件建一个可独立转发、可自动续期的账号。

- 支持 accessToken（桌面登录态）、`sk-…` API Key、Agent2API 导出账号文件、以及以上形态的批量多文件导入；
  解析逻辑 `credential_import()` 递归取字段（`accessToken` / `access_token` / `desktop_token` / `api_key` / `device_serial`），同层优先、最多 6 层。
- 明确拒绝并给出指引：4.3.0 加密 `config.json`（`desktopActiveSession`）与桌面端加密 `sessions.json`（`iv`/`tag`/`data`）。
- 原有三种登录方式（密码 / 验证码 / KEY）的形状与顺序都没动，仅新增 `file` 声明。
- 离线回归 `test-credential-import.mjs`：27 项断言（页签声明、三语言标签、四种凭据形态、批量、issue #1 表单形状、5 类错误分支）全 PASS；
  真机冒烟 `smoke-test.mjs` 全绿（`auth.methods` 输出 4 个方式，第 4 个为「导入凭据文件」）。

## 0.1.4：客户端指纹升 4.3.0 + 新协议兼容（ISO 到期时间 / 官方合计）

桌面端 4.3.0（build 8af6452）升级后实测：**登录/发码/统计/对话端点全部未变**，服务端版本闸已放开；
真正变化在数据格式与本地会话存储，本版逐项对齐：

1. **指纹升级**：`CLIENT_VERSION` → `4.3.0`，`User-Agent: scnet-client/4.3.0` 与 `version` 请求头同源跟随。
2. **`expireTime` 兼容 ISO 字符串**：4.3.0 起统计接口给 `2027-01-07T23:59:59` 这类无时区后缀的 ISO（北京时间），
   旧版只认数字会解析成 0 → 过期过滤失效、`expiresAt` 丢失。新增 `parse_iso_ms()`（零依赖，支持 `T`/空格分隔、
   小数秒、`Z`/`±HH:MM` 偏移，缺省按 UTC+8），旧数值秒/毫秒仍兼容。
3. **`totalLeft` 优先官方合计**：统计响应新增 `totalBalance / totalPurchaseCount / totalUsed`，
   顶层 `totalLeft` 直接采用官方 `totalBalance`（缺失时回退各模型剩余求和），与客户端显示的「可用合计」一致。
4. **额度缓存键 v3→v4**：旧缓存里 `expiresAt=0` 的脏数据随键名升级自然失效。
5. **冒烟脚本补桌面会话解密**：4.3.0 的 `desktopActiveSession.encrypted`（AES-256-GCM）本机解密取 accessToken，
   旧版明文 `accessToken` 仍兼容；对话用例自动改选「有余额」的模型，全零时改验预检拦截。

真机冒烟（2026-12-13，4.3.0 客户端会话）全绿：解密登录 → 31 模型 → 签到幂等 →
`GLM-5.3-Flash` 剩 0 窗口保留（expiresAt=2027-01-07）、`SCNet-Max` 6 券叠加 180M/剩 94,527,605（expiresAt=2026-12-20）、
`totalLeft=94,527,605`（官方值）→ SCNet-Max 流式对话 200 + usage 帧 → GLM-5.4 预检拦截。
离线三场景（`test-usage-mock.mjs [zero|iso]`）：部分零 / 全零 / ISO 过期剔除+解析+官方合计，全部 PASS。

## 0.1.3：额度窗口不再隐藏「有效但已用尽」的套餐

面板/限制器此前只给「还有余额」的模型建窗口，导致两种情况失真：模型额度为 0 时窗口直接消失、限制器拿不到该模型的数据，
账号所有模型都用尽时也不会出现「限制器 · 账号已跳过」。本版：

1. **只剔除过期/停用**：`status=disable` 或 `expireTime`（兼容 `endTime` / `validEndTime`，秒/毫秒均可）已过的套餐才排除；
   有效但 `balance=0` 的套餐继续建窗口（`remaining=0`、`remainingPercent=0`）。
2. **补 `quotaSources`**：每个模型一条，`id`/`models` 用模型 id，带 `remaining/total/used/remainingPercent/expiresAt`，
   限制器条件可按模型精确选源，命中时账号行显示「限制器 · N 个模型」。
3. **补顶层 `totalLeft`**：按模型合计剩余；宿主「账号主额度 · 全部模型」只认这个标量，
   缺了它条件永远判不出真假。全部模型为 0 时 `totalLeft=0`，账号会被跳过并显示「限制器 · 账号已跳过」。
4. 请求前预检沿用原有语义：模型不在清单或合计剩余 0 → 直接 402，不白耗上游调用。

离线验证（`test-usage-mock.mjs`，宿主 `http` 打桩 + 真实 wasm）：
- 部分为 0：`GLM-5.3-Flash` 保留 `limit=10,000,000 / remaining=0`（过期套餐未计入）、`SCNet-Max` 两套餐叠加 `500/300`，`totalLeft=300`；
- 全部为 0：两个模型窗口都保留，`totalLeft=0`。

## 0.1.1：逐模型额度窗口 + 请求前预检

### 一、同模型多套餐自动叠加（0.1.3 起零额度的有效套餐也保留）

上游 `resource/list/statistics` 的 `list` 是「套餐×模型」条目：同一模型会同时挂着多张券/多个套餐
（活动赠送包、基础包、已用尽待过期的包），每条有 `purchaseCount`（套餐总量）、`balance`（剩余）、`status`、`expireTime`。本版：

1. **自动叠加**：按 `resourceId` 把同模型所有有效套餐的 `purchaseCount` 与 `balance` 分别求和，
   窗口 `limit` = 套餐总量之和、`remaining` = 剩余之和、`amount` = 差值；停用/过期套餐直接剔除。
2. **用完才限制**：窗口始终保留（0 也显示），请求前预检按「合计剩余 = 0」直接返回 402。
3. 窗口 `key`/`label`/`models` 都用模型 id，标题即模型名（不写 `window` 字段，否则宿主把未知窗口码直接显示成 `model`）；多套餐时 label 标注「（N 个套餐叠加）」；**不输出总额窗口**（原「套餐合计」已彻底移除），无重置时间时不写 `resetsAt`。

实测（真实账号）：`GLM-5.3-Flash` 单套餐 `100,000,000` 总量 / 剩 `87,900,674`（87.9%）；
`SCNet-Max` 两张套餐叠加成 `60,000,000` 总量 / 剩 `14,721,716`（24.5%），窗口 label 显示「SCNet-Max（2 个套餐叠加）」。

### 二、请求前额度预检（限制器精准到模型）

此前只会在打完上游、拿到 402 后归因，仍白耗一次上游调用。本版把判定前移到发请求之前：

1. **`preflight_quota()`**：对话前用账号额度清单（同样是叠加后的合计）判定目标模型——
   - 不在免费额度清单 → 直接 `402 quota_exhausted`，消息列出有额度的模型与剩余量，**不下发上游**；
   - 在清单但合计余额为 0 → 直接 `402`「免费额度已用尽（合计 N tokens 已用完，包含 M 个套餐）」；
   - 读不到明细（KEY 登录）→ 放行，仍由 402 归因兜底（失败开放，不误拦）。
2. **额度清单缓存**：`quota_plans()` 按账号作用域写宿主 state（TTL 60s，schema v4），命中缓存时零管理面请求；未命中才打一次统计接口。
   模型名匹配大小写不敏感且允许后缀变体（`SCNet-Max-128k` → `SCNet-Max`）。

### 三、402 兜底归因

`402 Insufficient Balance` 不再一律报"额度耗尽"。先查账号额度资源清单：
模型不在清单 → 明确提示"该模型不在免费额度范围（并列出当前有额度的模型）"；在清单 → "额度已用尽，等待重置或领券"；
KEY 登录读不到明细时给保守提示。"本来没额度"与"额度用完"不再混淆。

实测（2026-12-09，真实账号）：`usage.query` 只返回两条窗口——`GLM-5.3-Flash`、`SCNet-Max`；其余 29 个模型无窗口、无总额窗口；
请求 `GLM-5.4` 在预检即被拦截，消息为「模型「GLM-5.4」不在本账号的免费额度范围｜当前有额度的模型：GLM-5.3-Flash(剩 87900674) / SCNet-Max(剩 14721716)」，未触达上游。

## 0.1.0 已含修复

1. **公开视图字段白名单**：宿主只允许官方键集（quwork 源码注释明示白名单）。自定义键（`id`/`loginKind`/`apiKeyTail`/`freeModels`）
   会被判"插件公开视图包含受保护内容或字段类型无效"。现仅用
   `name/uid/nickname/accountId/tokenTail/hasToken/available/hasCredentials/hasAccessToken/hasSession/hasRefreshToken/canRefresh/desktopAuth`，
   全标量字符串/布尔，并做凭据子串泄露扫描；`account.normalize` 兼容 `secret` / `payload.secret` / `pluginSecret` / `source.payload.inputs` 多信封。
2. **密码界面常驻直显**：methodIndex 0 改官方内联表单（`type: api` + `prompts[username, password(secret)]`），不再按钮→弹层。
3. **短信双入口**：顶层 sms 方法 + `admin.action(login.sms.send/verify)`；1016 为服务端通道故障（真号三变体实测坐实）。
4. **pack.json 无 BOM**：build.ps1 打包前字节级 BOM 防护，宿主严格 JSON 解析通过（"格式无效或存在重复字段"已修）。
5. **登录状态机墓碑化**：submit 后写 `done`/`failed` 墓碑（120s），宿主迟到 poll 幂等重放真实结果，不再误报"登录已过期或取消"。
6. **签到宿主入口对齐**：`checkin.claim` / `claim.status`，官方报告形状 `{outcome,message,credit,streak,retryAt}`。
7. **请求头与桌面端对齐**：`source: Electron`、`version: 4.4.1`（0.1.9 起，0.1.7–0.1.8 为 4.4.0）、`Accept-Encoding` 含 `br`、表单 `charset=UTF-8`；
   短信发码按参考实现最小头口径（仅 form + `User-Agent: scnet-client/<CLIENT_VERSION>`）。

## 发布与收录

- **GitHub Release**：`v0.1.8`（上一版，正式非 prerelease）与 `v0.1.9` 附对应 `{id}-{version}-wasm32-unknown-unknown.zip` 与同名 `.sha256`；历史版本保留为回滚点（原包不动）。
- **Gitee Release**：`v0.1.9` 已同步（`agentmax/scnet-agent2api`）。
- **自定义插件源（已上线）**：Agent2API → 插件 → 插件设置 → 插件源，填
  `https://gitee.com/agentmax/agent2api-plugin-source/raw/master/catalog.json`
  （schemaVersion 2，含本插件与 WorkSwarm 插件；catalog 内版本与资产随新版更新）。
- **社区自动收录（GitHub 通道）**：官方后台只扫 GitHub。需①公开非归档仓库根目录含 `pack.json`(protocol 1)/`wasm.json`(abi 1)；②正式 Release 附 `{id}-{version}-wasm32-unknown-unknown.zip`；③Topics 加 `agent2api-plugin`。包 id 不得占用官方前缀 `agent2api-wasm-`（故本包 id 为 `scnet-agent2api`）。镜像脚本见会话 scratch `github-mirror.mjs`（传 GitHub token 即一键完成三步）。

## 验证

```powershell
# 真机全链路诊断（默认只读；--mint 才签发 Activity Key）
node probe-scnet.mjs
# 活动券协议核对（默认只读；--claim 才真领）
node check-activity.mjs [--claim]
# 短信通道三变体实测（argv 传绑定手机号；只发码不验码）
node sms-probe.mjs <手机号>
# 插件 WASM 端到端冒烟（Node 模拟宿主 ABI + curl 真打上游；含真领活动券与免费模型对话）
node smoke-test.mjs
# usage 形状离线验证（宿主 http 打桩 + 真实 wasm）：部分零 / 全零 / ISO 到期 / 4.4.1 分页 / 旧 list 兼容
node test-usage-mock.mjs [zero|iso|pages|legacy]
# 凭据文件导入专项（页签声明 / 本地化标签 / 四种凭据形态 / 错误分支）
node test-credential-import.mjs
```

冒烟通过项（2026-12-08 全绿）：init/ping、login_methods 三入口形状、normalize（desktop_token 与 KEY 双路径）、
**normalize 常驻表单路由（空密码→参数校验）**、**admin.action 短信路由**、**view 全标量白名单**、token.ensure、
models.refresh、usage windows、checkin 幂等 skipped、GLM-5.3-Flash 流式对话 200 + finish=stop + [DONE] + usage 帧、
402→quota_limited、密码交互字段与取消墓碑。
桌面 accessToken 被客户端清空时冒烟自动回退客户端凭据目录 KEY（`~/.sclaw/agent/scnet-credentials/*.json`），管理面断言条件跳过。

## 构建

```powershell
pwsh -File build.ps1 -SdkPath <Agent2Providers\wasm\sdk 本地路径>
```

- 依赖：Rust stable（含 `wasm32-unknown-unknown` target）。本机 rustup 网络安装挂死时，可按
  `https://rsproxy.cn/dist/<date>/<component>-<ver>-<target>.tar.gz` 手动下载 rustc/cargo/rust-std(host+wasm)/rust-mingw
  解包合并进 `%USERPROFILE%\.rustup\toolchains\stable-x86_64-pc-windows-gnu`（注意组件 tar 包内还有一层同名目录）。
- `build.ps1` 优先直调工具链 bin 下的 cargo，绕开 rustup proxy 的组件 manifest 校验。
- 纯 wasm 无系统熵源：`getrandom` 启用 `custom` feature 并注册到宿主 `random.bytes`（RSA 填充随机数同源）。

## 目录

- `src/lib.rs`　全部协议与 ABI 实现
- `pack.json` / `wasm.json`　插件清单与能力/origin 声明
- `assets/scnet.png|svg`　图标（提取自计算服务.exe）
- `probe-scnet.mjs` / `check-activity.mjs` / `sms-probe.mjs` / `smoke-test.mjs`　真机验证脚本
- `dist/`　wasm 与可导入 ZIP（当前 0.1.9；旧版包留在 Release 里，不进仓）

