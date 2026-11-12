# 隐私脱敏功能文档

## 概述

Sub2API 的隐私脱敏功能可以在请求发送到上游 API 提供商之前自动检测并脱敏敏感信息（如 API 密钥、个人信息等），确保您的私密数据不会被发送到外部服务器。脱敏后的占位符会在响应返回时自动恢复，对最终用户透明。

### 主要特性

- ✅ **自动检测**：内置多种敏感信息检测规则（API 密钥、邮箱、电话等）
- ✅ **稳定占位符**：同一值总是生成相同的占位符，保证上下文一致性
- ✅ **流式支持**：完整支持流式响应（SSE）的脱敏和恢复
- ✅ **灵活动作**：对不同类型的敏感信息可配置不同动作（脱敏/警告/阻止）
- ✅ **自定义规则**：支持自定义正则表达式规则
- ✅ **白名单**：可配置永不脱敏的值
- ✅ **审计日志**：记录所有检测到的敏感信息（仅元数据，不存储原始值）

## 工作原理

### 脱敏流程

```
用户请求 → 检测敏感信息 → 替换为占位符 → 转发到上游
                                           ↓
用户收到响应 ← 恢复占位符 ← 上游响应
```

### 占位符格式

```
{{KIND_hash}}
```

例如：
- API 密钥：`{{API_KEY_a3b4c5d6}}`
- 邮箱：`{{EMAIL_x7y8z9w0}}`
- 电话：`{{PHONE_m1n2o3p4}}`

占位符使用 HMAC-SHA256 生成，保证：
1. **稳定性**：同一个值总是生成相同的占位符
2. **唯一性**：不同的值生成不同的占位符
3. **安全性**：无法从占位符反推原始值

### 内存存储

原始值到占位符的映射**仅存在于单次请求的内存中**，请求结束即释放，不会写入磁盘、数据库或日志。这确保：
- 没有持久化的安全风险，也不会随运行时间无限增长
- 响应（包括 SSE 流）边写边恢复，不会缓冲整个响应

## 安装和配置

### 1. 数据库迁移

脱敏功能需要两个数据库表：
- `privacy_masking_config`：存储配置
- `privacy_masking_log`：存储审计日志

迁移文件 `backend/migrations/250_privacy_masking.sql`（建表）和 `251_privacy_masking_log_endpoint_index_notx.sql`（按接口查询的索引）会在启动时自动应用。配置保存后立即生效（多实例约 10 秒内同步）。

### 2. 后端配置

在 `main.go` 或路由配置中添加脱敏服务和处理器：

```go
import (
    "github.com/Wei-Shaw/sub2api/internal/repository"
    "github.com/Wei-Shaw/sub2api/internal/service"
    "github.com/Wei-Shaw/sub2api/internal/handler/admin"
)

// 创建服务
maskingService, _ := service.NewPrivacyMaskingService()
maskingRepo := repository.NewPrivacyMaskingRepository(db)
maskingHandler := admin.NewPrivacyMaskingHandler(maskingRepo, logger)

// 注册路由
adminGroup.GET("/privacy-masking/config", maskingHandler.GetGlobalConfig)
adminGroup.PUT("/privacy-masking/config", maskingHandler.UpdateGlobalConfig)
adminGroup.GET("/privacy-masking/logs", maskingHandler.ListLogs)
adminGroup.GET("/privacy-masking/stats", maskingHandler.GetStats)
```

### 3. 前端路由

在前端路由配置中添加：

```typescript
{
  path: '/admin/privacy-masking',
  name: 'AdminPrivacyMasking',
  component: () => import('@/views/admin/PrivacyMaskingView.vue'),
  meta: {
    title: '隐私脱敏',
    requiresAuth: true,
    requiresAdmin: true
  }
}
```

### 4. 导航菜单

在管理后台导航菜单中添加入口：

```vue
<RouterLink to="/admin/privacy-masking">
  隐私脱敏
</RouterLink>
```

## 使用指南

### 启用脱敏

1. 登录管理后台
2. 进入 "隐私脱敏" 页面
3. 打开 "启用隐私脱敏" 开关

### 基础配置

**脱敏密钥和令牌**：检测并脱敏
- OpenAI API 密钥（`sk-...`）
- Anthropic API 密钥（`sk-ant-...`）
- GitHub Token（`ghp_...`, `gho_...`）
- JWT Token
- 私钥（PEM 格式）
- 密码字段

**脱敏个人信息**：检测并脱敏
- 邮箱地址
- 电话号码（美国、中国格式）
- 信用卡号
- 身份证号

### 动作配置

对每种敏感信息类型，可以配置三种动作：

1. **脱敏（Mask）**：替换为占位符，请求正常发送
2. **警告（Warn）**：记录日志但不脱敏，请求正常发送
3. **阻止（Block）**：检测到后直接拒绝请求

### 白名单

对于某些已知安全的值（如测试密钥），可以添加到白名单：

```
sk-test-1234567890
test@example.com
+1234567890
```

白名单中的值会被精确匹配（不区分大小写），永远不会被脱敏。

### 自定义规则

使用正则表达式定义自定义检测规则：

```
模式：secret-[a-zA-Z0-9]+
动作：阻止
```

## 规则层 × 智能层（L1 × L2）配合说明

| | 规则层（L1） | 智能层（L2，可选） |
|---|---|---|
| 实现 | 进程内正则：内置规则 + 自定义规则 + 白名单 | Presidio 旁路服务（NER） |
| 启用条件 | 打开「启用隐私脱敏」总开关 | 总开关 **且** 「智能检测」开关 **且** 配置了旁路地址 |
| 扫描范围 | 整个 JSON 请求体 | 仅消息正文类字段（`content`、`text`、`system`、`prompt`、`input`、`instructions`、`query`），最多最近 32 KB |
| 典型类型 | API_KEY、TOKEN、PASSWORD、EMAIL、PHONE、CREDIT_CARD、自定义 | PERSON、LOCATION、ORG（可选 NRP、DATE_TIME） |
| 管理后台标注 | 蓝色「规则检测（L1）」 | 紫色「智能检测（L2）」+「可选旁路」 |
| 日志来源 `source` | `rule` | `smart` |

执行顺序与规则：

1. **总开关同时控制两层。** 关闭「启用隐私脱敏」时两层都不运行，旁路不会被调用，请求原样转发，也不写脱敏日志。
2. **L1 总是先运行。** 只要总开关打开，规则层就会对请求体做检测。
3. **L2 在 L1 之后、可选。** 只有「智能检测」开关打开且旁路地址可用（管理后台填写或环境变量 `PRIVACY_MASKING_SMART_URL`）时才调用旁路；开关打开但地址为空时记为 `unconfigured` 并跳过。
4. **重叠时 L1 优先。** 先确定 L1 的命中区间，再加入与任何 L1 命中都不重叠的 L2 命中；只要有一个字节重叠，L2 命中整体丢弃，保证 L1 识别出的密钥不会被 L2 区间截断而部分外泄。
5. **旁路失败只跳过 L2。** 超时（默认 80 ms）、HTTP 非 200、连接失败或响应无法解析时，本次请求只是没有 L2 命中（`smart_status=degraded`），L1 的命中与动作照常生效：L1 命中「阻止」类型时请求仍返回 403。不会因为 L2 失败本身拒绝请求；但上游自身的错误、配置读取失败（503）等原有行为不变，并不是所有请求都会返回 200。
6. **合并后按类型动作处理。** 每种类型的动作（脱敏 / 仅警告 / 阻止）对两层命中同样适用；任一层命中「阻止」类型都会在发往上游前拦截请求（403）。脱敏后的占位符在响应和 SSE 中照常恢复。

日志中的来源字段（迁移 `253_privacy_masking_log_source.sql`，仍然只存元数据，不存原文）：

- `detections`：`[{"kind":"API_KEY","source":"rule","count":1,"action":"mask"}, {"kind":"PERSON","source":"smart","count":2,"action":"mask"}]`，按「来源 + 类型」聚合；`kinds` / `actions` 仍是不区分来源的汇总，保持兼容。
- `smart_status`：空 = 未启用智能检测；`ok` = 已调用旁路；`degraded` = 超时 / 出错已跳过 L2；`unconfigured` = 已启用但没有地址，已跳过 L2。
- `value_samples[].source`：每个样本的来源（只有前缀和长度）。
- 查询：`GET /api/v1/admin/privacy-masking/logs?source=rule|smart` 按来源过滤；`GET /api/v1/admin/privacy-masking/stats` 返回 `by_source`（各来源命中值数量）。迁移 253 之前的旧日志没有 `detections`，界面按「规则」显示，不计入 `by_source`。

管理后台对应：规则配置页顶部的「配合说明」卡片；规则类卡片带蓝色「规则检测（L1）」标签；智能检测卡片带紫色「智能检测（L2）」与「可选旁路」标签，并单独显示旁路连接状态（与启用开关相互独立）；脱敏日志页新增「来源」列和来源筛选，命中徽章前缀「规则·」/「智能·」，L2 降级的请求会额外显示「智能层已降级（仅规则）」。

## 智能脱敏（Presidio 旁路，可选）/ Smart detection

规则脱敏（L1，正则，进程内 CPU）之外，可以再开启 L2 智能检测：后端把请求中**消息正文类字段**（`content`、`text`、`system`、`prompt`、`input`、`instructions`、`query` 下的字符串）送到 Presidio 旁路服务，识别人名、地点、机构等实体，然后用与规则相同的 `{{KIND_hash}}` 占位符替换，并在响应 / SSE 中恢复。`model`、`role`、工具名等字段不会送检，也不会被改写。

- 实体类型 → 占位符类型：`PERSON`、`LOCATION`、`ORG`（默认启用），以及可选的 `NRP`（国籍/宗教/政治团体）、`DATE_TIME`（误报较多，默认关闭）。
- 动作沿用「类型与动作」：在智能检测区块为每种实体选择 脱敏 / 仅警告 / 阻止请求。
- 日志与规则命中写在同一张 `privacy_masking_log` 表里，`kinds` 中会出现 `PERSON` 等类型，**只记录类型、数量和长度，不记录原文**（这些类型不保留前缀）。
- 规则命中与智能命中重叠时，规则结果优先；日志通过 `detections[].source` 区分来源（见上一节）。

### 降级行为

- 旁路的每次调用都有**硬超时**（默认 80 ms，可配 10~5000 ms）。超时、连接失败、HTTP 非 200、响应无法解析、地址未配置时，本次请求**只跳过智能层**：规则层（L1）的命中与动作照常生效（L1 命中「阻止」类型仍返回 403），不会因 NER 失败本身拒绝请求。
- 降级时后端每 30 秒最多打一条 `smart detection unavailable, falling back to rules only` 警告日志。
- 与规则脱敏不同：配置读取失败仍然按原逻辑返回 503（失败即阻断）；只有 NER 本身的失败才会降级。
- 关闭「智能检测」开关时完全不调用旁路，行为与之前一致。

### 本地启动

**方式一：docker compose（推荐）**

`deploy/docker-compose.dev.yml` 已包含 `privacy-ner` 服务，后端默认通过 `PRIVACY_MASKING_SMART_URL=http://privacy-ner:5002` 访问：

```bash
cd deploy
docker compose -f docker-compose.dev.yml up --build -d
docker compose -f docker-compose.dev.yml logs -f privacy-ner   # 看到 "privacy-ner listening" 即就绪（首次加载模型约 10~20 秒）
```

然后在 管理后台 → 隐私脱敏 → 规则配置 → 「智能检测 / Smart detection」：打开开关，地址留空（使用环境变量）或填写 `http://privacy-ner:5002`，点「检测连接」，保存。

生产 compose（`deploy/docker-compose.yml`）中该服务放在 `smart-masking` profile 下，默认不启动：

```bash
cd deploy
docker compose --profile smart-masking up -d --build
```

注意：`docker-compose.yml` 默认使用上游镜像 `weishaw/sub2api`，只有使用本 fork 构建的镜像才包含智能脱敏代码。

**方式二：直接运行 Python（无 Docker）**

```bash
cd deploy/presidio
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python app.py                      # 默认监听 0.0.0.0:5002
curl -s localhost:5002/health
curl -s -X POST localhost:5002/analyze -H 'content-type: application/json' \
  -d '{"text":"Ask John Smith in Seattle. 李明住在上海。"}'
```

后端启动时设置 `PRIVACY_MASKING_SMART_URL=http://127.0.0.1:5002`，或在管理后台填写地址。

### 旁路 API

- `GET /health` → `{"status":"ok","languages":["en","zh"]}`
- `POST /analyze`，请求 `{"text": "...", "entities": ["PERSON","LOCATION","ORG"], "min_score": 0.6}`（`entities`、`min_score`、`language` 可选），响应 `[{"start":0,"end":10,"kind":"PERSON","score":0.85}]`。`start` / `end` 为 Unicode 码点偏移（左闭右开）。
- 旁路只返回位置与类型，不记录、不保存请求文本。

### 配置项

| 位置 | 名称 | 默认值 | 说明 |
|---|---|---|---|
| 管理后台 | 智能检测开关 `smart_masking_enabled` | 关闭 | 总开关；保存后立即生效（其他实例 10 秒内） |
| 管理后台 | 旁路服务地址 `smart_sidecar_url` | 空 | 为空时用环境变量 `PRIVACY_MASKING_SMART_URL` |
| 管理后台 | 超时 `smart_timeout_ms` | 80 | 单次请求硬超时（10~5000） |
| 管理后台 | 置信度阈值 `smart_min_score` | 0.6 | 0~1，低于阈值的实体忽略 |
| 管理后台 | 实体类型 `smart_entities` | PERSON, LOCATION, ORG, EMAIL, PHONE, CREDIT_CARD, ID_NUMBER | 动作在同一区块设置；还可选 NRP/DATE_TIME/IP_ADDRESS/IBAN/URL |
| 管理后台 | 影子模式 `smart_shadow_mode` | 关闭 | 打开后 L2 只记日志不改写、不因 L2 阻断 |
| 后端环境变量 | `PRIVACY_MASKING_SMART_URL` | compose 中为 `http://privacy-ner:5002` | 后台地址留空时使用 |
| 旁路环境变量 | `PRIVACY_NER_LANGUAGES` | `en,zh` | 加载的语言模型 |
| 旁路环境变量 | `PRIVACY_NER_MIN_SCORE` | 0.5 | 旁路侧最低阈值（与后台阈值取较大者） |
| 旁路环境变量 | `PRIVACY_NER_MAX_TEXT_CHARS` | 65536 | 单次分析的最大字符数 |
| 旁路环境变量 | `PRIVACY_NER_PORT` | 5002 | 监听端口 |
| compose 构建参数 | `PRIVACY_NER_PIP_INDEX_URL` | PyPI 官方源 | 国内可改为镜像源；spaCy 模型包仍从 GitHub Releases 下载 |

配置保存在 `privacy_masking_config` 表（迁移 `252` / `254` 新增智能检测与 shadow 列），管理员 API 新增 `POST /api/v1/admin/privacy-masking/smart/check`（检测旁路连通性，`url` 为空时检测已保存地址）。

旁路另含中文人名词表与宽松姓+名模式（补小模型漏检，如「张伟」「马云」）、中国身份证与大陆手机号识别器；扫描覆盖消息正文与 tool/function 参数，32KB 预算按风险优先保留。Shadow 模式只记 L2 日志。

### 模型与限制

- 使用 Presidio Analyzer 2.2 + spaCy 小模型 `en_core_web_sm`、`zh_core_web_sm`（纯 CPU，镜像约 850 MB，常驻内存约 450 MB）。中英混排文本会两种模型各跑一次再合并，单次约 5~15 ms。
- 小模型准确率有限：中文人名、少见地名、英文小写人名都可能漏检；也可能把普通词误判为机构。需要更高准确率时可把 `PRIVACY_NER_EN_MODEL` / `PRIVACY_NER_ZH_MODEL` 换成 `*_lg` 模型（需自行修改 `requirements.txt`，延迟和内存会上升，相应调大超时）。
- 每次请求最多送检约 32 KB 文本，超出时优先保留最新的消息；更早的长对话历史只做规则脱敏。
- 实体在原始 JSON 中按「UTF-8 原文」和「`\uXXXX` 转义」两种编码查找；其他罕见编码形式会漏掉（只影响 L2，不影响规则）。
- 英文实体要求两侧不是字母数字（避免 `Ann` 命中 `Annual`）；中文实体按子串匹配。
- 旁路超时会直接放弃这次的智能结果，不会重试。

## Docker 部署

### 完整部署步骤

1. **拉取最新代码**

```bash
cd /path/to/sub2api
git pull origin main
```

2. **重新构建镜像**

```bash
docker-compose down
docker-compose build
```

3. **启动服务**

```bash
docker-compose up -d
```

4. **检查迁移**

```bash
docker-compose logs backend | grep migration
```

确认 `250_privacy_masking.sql` 迁移已应用。

5. **访问管理界面**

打开浏览器访问：`https://your-domain.com/admin/privacy-masking`

### 仅更新后端

如果只修改了后端代码：

```bash
docker-compose stop backend
docker-compose build backend
docker-compose up -d backend
```

### 仅更新前端

如果只修改了前端代码：

```bash
docker-compose stop frontend
docker-compose build frontend
docker-compose up -d frontend
```

### 环境变量（可选）

在 `docker-compose.yml` 或 `.env` 中添加：

```yaml
environment:
  - MASKING_ENABLED=true
  - MASKING_LOG_RETENTION_DAYS=180
```

## 监控和审计

### 查看脱敏日志

管理后台 → 隐私脱敏 → **「脱敏日志」** 标签页（`/admin/privacy-masking?tab=logs`）：

- **统计卡片**：所选时间范围内的脱敏事件数、被阻止的请求数、已脱敏/仅警告的值数量
- **按 API 接口统计**：每个接口（如 `/v1/messages`、`/v1/chat/completions`、`/v1beta/models/{model}:generateContent`）的事件数、阻止数、命中值数和最近一次时间；点击某一行即按该接口过滤
- **日志列表**：时间、接口 / 模型、调用方（用户 ID、API Key ID、分组 ID）、命中类型及数量、处理结果（脱敏/警告/阻止数量）、是否阻止、请求 ID
- **过滤条件**：API 接口、类型、结果（已阻止/已通过）、时间范围（含自定义）、模型、用户 ID、API Key ID；支持分页

日志只记录元数据，**绝不包含原始敏感值**；值示例只保留长度，API_KEY/TOKEN 类型额外保留前 4 个字符（如 `sk-a...`，属于公开的格式前缀）。

记录规则：
- 网关所有入口（`/v1`、`/v1beta`、根路径别名、`/backend-api/codex`、`/antigravity`）的 POST/PUT/PATCH JSON 请求体都会检测
- 命中任意规则（脱敏、警告、阻止）即写一条日志；被阻止的请求也会记录
- 日志在请求转发前异步写入，上游失败不影响记录；未启用脱敏时不产生日志
- 接口名使用实际路径；带路径参数的路由使用路由模板，Gemini 的模型名归一为 `{model}`

### 日志保留

目前没有自动清理，`privacy_masking_log` 会持续增长，可按 `detected_at` 定期手动清理。

### API 查询

所有接口位于 `/api/v1/admin/privacy-masking`，返回统一的 `{code, message, data}` 结构，需管理员登录。

```bash
# 分页查询日志（page / page_size，page_size 最大 200）
GET /api/v1/admin/privacy-masking/logs?page=1&page_size=20

# 过滤：endpoint、kind、source（rule / smart）、model（模糊）、user_id、api_key_id、group_id、blocked、start_time / end_time（RFC3339）
GET /api/v1/admin/privacy-masking/logs?endpoint=/v1/messages&kind=API_KEY&blocked=true&start_time=2026-11-01T00:00:00Z

# 按 API 接口聚合（可选 start_time / end_time）
GET /api/v1/admin/privacy-masking/logs/endpoints

# 统计概览（since 默认 24 小时前）
GET /api/v1/admin/privacy-masking/stats?since=2026-11-01T00:00:00Z
```

## 性能影响

### 计算开销

- 正则匹配：每个规则约 0.1-1ms（取决于文本长度）
- 总开销：通常 < 10ms

### 内存使用

- 占位符映射只在单次请求内存在，请求结束即释放

### 优化建议

1. **限制自定义规则数量**：过多的正则规则会增加延迟
2. **使用白名单**：对频繁出现的已知安全值添加白名单
3. **定期清理日志**：`privacy_masking_log` 目前没有自动清理

## 安全考虑

### 安全特性

✅ **不存储原始值**：只在内存中临时保存，不写入磁盘
✅ **审计日志**：仅存储元数据（类型、数量、前缀）
✅ **默认阻止**：如果脱敏失败，默认拒绝请求
✅ **HMAC 保护**：占位符使用密钥哈希，不可预测

### 风险和限制

⚠️ **跨事件拆分**：模型若把一个占位符拆到多个 SSE 事件里输出，该占位符无法恢复
⚠️ **非 JSON 请求**：multipart、二进制等非 JSON 请求体不检测
⚠️ **通用长串规则**：32 位以上字母数字串（如哈希）也会被视为 API_KEY 脱敏；紧邻 `+ / =` 的 base64 片段会被跳过
⚠️ **上游缓存**：如果上游缓存了占位符响应，需要清除缓存
⚠️ **规则完整性**：内置规则无法覆盖所有情况，可能有漏检
⚠️ **智能检测**：依赖 NER 模型，可能漏检或误报；旁路超时 / 不可用时只做规则脱敏（见「智能脱敏」）

### 最佳实践

1. **测试环境验证**：先在测试环境启用，验证不影响业务
2. **逐步启用**：先启用 "仅警告" 模式，观察一段时间后再启用脱敏
3. **监控日志**：定期检查审计日志，调整规则
4. **白名单管理**：及时更新白名单，避免误报

## 故障排除

### 问题：启用后请求失败

**可能原因**：脱敏后的 JSON 格式损坏

**解决方案**：
1. 检查自定义规则是否过于宽泛
2. 将可疑类型的动作改为 "警告"
3. 查看日志确认被阻止的原因

### 问题：响应中占位符未恢复

**可能原因**：
1. 模型把占位符拆到了多个流式事件中
2. 模型改写了占位符（大小写、空格）
3. 响应来自上游缓存

**解决方案**：
1. 重新发送请求
2. 清除上游缓存
3. 检查响应处理逻辑

### 问题：性能下降

**可能原因**：自定义规则过多或过于复杂

**解决方案**：
1. 减少自定义规则数量
2. 优化正则表达式
3. 使用白名单减少匹配次数

## 技术实现

### 架构组件

```
┌─────────────────────────────────────────┐
│           Client Request                 │
└───────────────┬─────────────────────────┘
                │
                ↓
┌─────────────────────────────────────────┐
│      Privacy Masking Middleware          │
│  - Load Config                           │
│  - Detect Sensitive Data                 │
│  - Replace with Placeholders             │
│  - Store Mapping (Memory Only)           │
└───────────────┬─────────────────────────┘
                │
                ↓
┌─────────────────────────────────────────┐
│      Forward to Upstream API             │
└───────────────┬─────────────────────────┘
                │
                ↓
┌─────────────────────────────────────────┐
│      Upstream Response                   │
└───────────────┬─────────────────────────┘
                │
                ↓
┌─────────────────────────────────────────┐
│      Privacy Masking Middleware          │
│  - Restore Placeholders                  │
│  - Return to Client                      │
└───────────────┬─────────────────────────┘
                │
                ↓
┌─────────────────────────────────────────┐
│           Client Response                │
└─────────────────────────────────────────┘
```

### 关键文件

**后端**：
- `backend/internal/service/privacy_masking.go` - 核心脱敏服务
- `backend/internal/service/privacy_masking_middleware.go` - 中间件
- `backend/internal/repository/privacy_masking_repo.go` - 数据访问
- `backend/internal/handler/admin/privacy_masking_handler.go` - API 处理器
- `backend/internal/service/privacy_masking_smart.go` - 智能检测（Presidio 旁路客户端、字段提取、降级）
- `backend/migrations/250_privacy_masking.sql`、`251_*`、`252_privacy_masking_smart_detection.sql`、`253_privacy_masking_log_source.sql` - 数据库迁移
- `deploy/presidio/` - Presidio 旁路服务（app.py、Dockerfile、requirements.txt）

**前端**：
- `frontend/src/views/admin/PrivacyMaskingView.vue` - 管理界面

### API 端点

- `GET /api/v1/admin/privacy-masking/config` - 获取配置
- `PUT /api/v1/admin/privacy-masking/config` - 更新配置（校验动作与正则，保存即生效）
- `GET /api/v1/admin/privacy-masking/logs` - 分页查询日志（支持接口、类型、结果、时间等过滤）
- `GET /api/v1/admin/privacy-masking/logs/endpoints` - 按 API 接口聚合
- `GET /api/v1/admin/privacy-masking/stats` - 统计概览
- `POST /api/v1/admin/privacy-masking/smart/check` - 检测智能脱敏旁路连通性

## 参考

### 灵感来源

本功能参考了 [yetone/magpie](https://github.com/yetone/magpie) 项目的隐私脱敏实现，感谢开源社区的贡献。

### 许可证

- Sub2API: LGPL-3.0
- Magpie: MIT

## 支持

如有问题或建议，请提交 Issue 或 Pull Request。
