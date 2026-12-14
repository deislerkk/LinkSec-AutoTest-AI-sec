# 项目级 Token 计量后端（tokenmeter 原生化移植）实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 `/api/usage*` 4 条 501 预留端点换成真实现：每次成功的模型调用逐条归属到项目记账、按天汇总、按生效日期版本化的单价表派生金额；对话必须绑定项目才允许 agent 运行；下线旧 Token 端点并改掉前端两处调用。

**Architecture:** 以参考实现（原版 LinkSec goserver 已交付的 `internal/tokenmeter`，见下方 Spec）为蓝本，把它从「内存记录单元 + 文件持久化」原生化为本仓库的「SQLite 存储 + 可注入 Store 接缝」。新包 `internal/tokenmeter` 拥有全部台账/汇总/价格/读模型逻辑与全部校验；`internal/database` 提供 SQLite Store 实现与 DDL/迁移；`internal/handler` 只解析请求、调用模块、映射状态码。归属强制分两层：`prepareMultiAgentSession`（4 个对话入口 + 批任务 + 机器人）校验对话已绑定现有项目；记账闭包在运行侧拒绝无项目用量。

**Tech Stack:** Go（module `linksec-ai`）、Gin、SQLite（mattn/go-sqlite3，**本机 CGO_ENABLED=0，DB 依赖测试不可跑**）、Eino adk（v0.9.14）、原生 JS 前端。

**Spec:**
- 冻结契约：`C:\Users\16095\Desktop\开发测试成果\LinkSec·AutoTest AI\project-token-usage\project-token-usage\api.md`（字段名与嵌套形状**不可改**）
- 总规格：同目录 `spec.md`；决策记录 `issues/01..08-*.md`
- 参考实现（移植蓝本，逻辑可逐文件对照）：`C:\Users\16095\Desktop\开发测试成果\LinkSec·AutoTest AI\autotest1211-Token计量\autotest\goserver\internal\tokenmeter\`（tokenmeter.go / entries.go / prices.go / report.go / legacy.go + 各 `*_test.go`）与 `...\goserver\internal\httpapi\usage.go`
- 目标仓库：`D:\claude\LinkSec_AutoTest_AI`（main HEAD cb2a9c3，v1.7.20）

## Global Constraints

- **契约冻结**：响应字段名、嵌套形状、`error_kind` 标识、排序规则、资源边界（明细 10,000 / 价格 2,000 项 / 单价 0..1,000,000 六位小数 / 区间 3,660 天 / 每页 ≤200 / actor 64B / title 200B）一律以 api.md 为准。JSON 时间格式 `"2006-01-02T15:04:05"`，日期 `"2006-01-02"`，month 桶 `"2006-01"`，本地时区。
- **已拍板决策**：① 对话必须绑定项目才允许 agent 运行（未绑定 → `project_required`；项目不存在 → `project_not_found`；都在调用模型前拒绝且不记账）；② 删除旧端点 `/api/usage/tokens`、`/api/conversations/:id/token-usage` + 改 `dashboard.js:165`、`chat.js:6361`（hydrateConversationTokenUsage）两处调用，无过渡期；③ 裸调用仅攻击链 builder 补 `chain_analysis` 入账，其余不入账（见下方盲区清单）。
- **本机无 CGO**：`mattn/go-sqlite3` stub（`CGO_ENABLED=0`）。**所有新增测试不得依赖 `*database.DB`**——模块测试用内存假 Store，handler 测试用假 meter 接口。SQL Store 本体不新增本机测试，正确性靠移植保真 + `go build`/`go vet` + Linux 冒烟。分包回归用**分包计数对照**：先跑一遍基线并记录（旧基线参考：config 0 / security 6 / handler 36 / app 9 / project 6 FAIL，以开跑当日实测为准，不得新增 FAIL）。
- **口径决定**：本仓库无 mock 模式 → `estimated` 恒 `false`（契约字段保留，读模型 estimated 组恒零值补齐）；Eino `schema.TokenUsage` 无缓存写字段 → `cache_write_tokens` 恒 0（契约语义「供应商没有报告时为 0」）；每调用的模型名不在 `ResponseMeta` 中 → 明细 `model` 取该次运行配置的 `ModelName`（空则 `unknown`）。
- **已知盲区（决策③，不入账，写进文档与代码注释）**：摘要子模型（`internal/multiagent/eino_summarize.go` / `eino_agentic_summarize.go`，Eino 库内 Generate，事件 `Output==nil` 被 `eino_adk_run_loop.go:300-302` 跳过）；plan_execute planner/replanner（Eino 预置重建消息丢 `ResponseMeta.Usage`）；fofa.go:437、hitl_audit_agent.go:62、config.go:1272/1448（连通性测试）、vision/client.go:84/135、workflow/draft_generator.go:320、knowledge/wire_retriever.go:37-64。
- **不改**：`eino_usage_summary` 过程详情事件照常发射（聊天时间线 UI 在用）；供应商适配器调用方式；RBAC 目录既有权限；前端除两处调用点外的任何页面。
- 提交信息以 `Co-Authored-By: Claude Code <noreply@anthropic.com>` 结尾。

## Review Focus（实现者自查这五类输入，对应测试已钉在所属任务）

1. **升级后存量未绑定对话立即被拒**（机器人/批队列无 `config.project.default_project_id` 时全线断）：错误文案必须可操作（提示绑定项目或设置 default_project_id）→ Task 8 错误映射测试 + 运维注意项。
2. **迁移中断**（两步落盘之间进程退出/落盘失败）：最多重计一条、绝不丢一条 → Task 6 崩溃注入测试。
3. **价格表字面量边界**：字符串 `"2"`、布尔、`null`、显式 `cached_input: null`、7 位小数、`(model, effective_from)` 重复、2,001 项 → 任一非法整份不生效 → Task 3 校验矩阵测试。
4. **游标指向已被淘汰的明细 id**：必须 `bad_cursor` 而不是空页 → Task 5 保留淘汰 + 游标测试。
5. **金额逐级对账**：`totals` = `projects`/`models`/`kinds`/`series` 各维度之和，8 位小数舍入顺序（行舍入→求和→输出舍入）→ Task 4 对账测试。

---

### Task 1: tokenmeter 模块骨架——类型、校验、拒绝类别

**Files:**
- Create: `internal/tokenmeter/tokenmeter.go`（包注释、Kind/Usage/Entry/Options/Service、appendEntry 校验、truncateUTF8）
- Create: `internal/tokenmeter/tokenmeter_test.go`

**Interfaces:**
- Consumes: 无（新包）。
- Produces（后续所有任务依赖，签名固定）:
  - `type Kind string`；常量 `KindAnalysis Kind = "analysis"`、`KindChainAnalysis = "chain_analysis"`、`KindOrchestration = "orchestration"`；`func (k Kind) Valid() bool`
  - `type Usage struct { PromptTokens, CachedTokens, CacheWriteTokens, CompletionTokens, ReasoningTokens, TotalTokens int; Estimated bool }`
  - `type Entry struct { ProjectID string; Kind Kind; Actor, RunID, Title, Model string; Usage Usage }`
  - `type ProjectRef struct { ID, Name string }`
  - `type Options struct { Projects func() []ProjectRef; Now func() time.Time; MaxEntries int }`（零值可用；审计在 handler 层做，模块不持 Audit）
  - 常量 `DefaultMaxEntries = 10000`、`TimeLayout = "2006-01-02T15:04:05"`、`DateLayout = "2006-01-02"`
  - 错误：`ErrProjectRequired`、`ErrBadKind`、`ErrNegativeUsage`（文案照抄参考实现 tokenmeter.go:55-61）
  - `func (s *Service) appendEntry(e Entry) (id int64, err error)`（校验通过返回生成的 id；校验失败不写任何记录）
  - `func truncateUTF8(s string, n int) string`（UTF-8 边界截断）

**步骤**（校验逻辑逐行照抄参考 `tokenmeter.go:182-202` 与 `:309-318`，仅把 records.Create 换成返回 id 占位）：

- [ ] **Step 1: 写失败测试**（`tokenmeter_test.go`）——覆盖：空白/空 `ProjectID` → `ErrProjectRequired`；三种合法 Kind 之外的串 → `ErrBadKind`；六项计数任一为负 → `ErrNegativeUsage`；actor 空白 → 落账为 `anonymous`；model 空白 → `unknown`；中文标题 200 字节边界截断后不出现烂字节；`strings.TrimSpace(e.ProjectID)` 裁剪后过校验。
- [ ] **Step 2:** `go test ./internal/tokenmeter/` → FAIL（类型未定义）
- [ ] **Step 3:** 实现 tokenmeter.go（校验常量、类型、appendEntry 的校验段；Service 持 Options + seq atomic.Uint64 + mu；写入部分本任务留 TODO 标记，Task 2 补全）
- [ ] **Step 4:** `go test ./internal/tokenmeter/` → PASS
- [ ] **Step 5:** 记录基线：`go test ./... 2>&1 | grep -c FAIL` 及各包 FAIL 数，写进提交信息或任务笔记
- [ ] **Step 6:** `git add internal/tokenmeter/ && git commit -m "feat(tokenmeter): entry shape, kinds and rejection rules (ported)"`

### Task 2: Store 接缝 + memStore 假实现 + 记账与保留淘汰

**Files:**
- Create: `internal/tokenmeter/store.go`（Store 接口、StoredEntry、RollupRow、LegacyRow）
- Create: `internal/tokenmeter/memstore.go`（测试用内存实现，**不导出**）
- Modify: `internal/tokenmeter/tokenmeter.go`（appendEntry 写入段 + Record）
- Test: `internal/tokenmeter/memstore_test.go`（或并入 tokenmeter_test.go）

**Interfaces:**
- Consumes: Task 1 全部类型。
- Produces:
  - `type StoredEntry struct { ID int64; CreatedAt string; Entry }`（CreatedAt 为 TimeLayout 字符串）
  - `type RollupRow struct { Day, ProjectID string; Kind Kind; Model string; Estimated bool; Calls, PromptTokens, CachedTokens, CacheWriteTokens, CompletionTokens, ReasoningTokens, TotalTokens int; UpdatedAt string }`
  - `type Store interface {`
    `RecordUsage(e StoredEntry) error`（一个事务：写明细 + 按 `日期/项目/用途/模型/是否估算` upsert 累加 + 淘汰超出 MaxEntries 的最旧明细）`;`
    `Rollups(from, to, projectID string) ([]RollupRow, error)`（day 两端含；projectID 空=不过滤）`;`
    `QueryEntries(f EntryFilter) (page []StoredEntry, hasMore bool, err error)`、`EntryByID(id int64) (StoredEntry, bool, error)`、`Retention() (count int, oldest string, err error)`（Task 5 定义 EntryFilter，本任务先留接口位）`;`
    `LoadPrices() (raw []byte, ok bool, err error)`、`SavePrices(raw []byte) error`（Task 3 用）`;`
    `LoadLegacy() (l Legacy, ok bool, err error)`、`SaveLegacy(l Legacy) error`（Task 6 用）`;`
    `LegacySource() ([]LegacyRow, error)`、`DeleteLegacySourceRow(id string) error`（Task 6 用）`}`
  - `type LegacyRow struct { ID string; Calls, PromptTokens, CompletionTokens, TotalTokens int }`
  - `func New(st Store, o Options) *Service`；`func (s *Service) Record(e Entry)`（fire-and-forget，拒绝只留日志——生产接缝）

**步骤**（记账语义照参考 tokenmeter.go:203-266：一次记账在模块锁内完成；「唯一时刻」`s.at` 同时派生 created_at 与汇总 day）：

- [ ] **Step 1: 写失败测试**（注入时钟 `Now`）：同一天 2 次记账 → 2 条明细 + 1 行汇总（calls=2、六项计数累加）；`Estimated true/false` 落不同汇总行；注入时钟跨 23:59→00:01 两次记账 → 两个 day；`MaxEntries=3` 注 4 条 → 最早 1 条被淘汰且 `Rollups` 总量不变；`Record` 对非法条目零写入（`Rollups`/`Retention` 均空）。
- [ ] **Step 2:** `go test ./internal/tokenmeter/` → FAIL
- [ ] **Step 3:** 实现 store.go 接口 + memstore.go（map 按 5 元组键 upsert；entries 按 id 有序切片 + 超限淘汰）+ appendEntry 写入段（捕获唯一时刻 → 构造 StoredEntry → `st.RecordUsage`）
- [ ] **Step 4:** `go test ./internal/tokenmeter/` → PASS
- [ ] **Step 5:** `git commit -m "feat(tokenmeter): store seam, memstore and record with retention"`

### Task 3: 价格表——类型、整体校验、版本适用与金额计算

**Files:**
- Create: `internal/tokenmeter/prices.go`
- Create: `internal/tokenmeter/prices_test.go`

**Interfaces:**
- Consumes: Store（LoadPrices/SavePrices）、`round8`。
- Produces:
  - `type PriceVersion struct { Model string `json:"model"`; EffectiveFrom string `json:"effective_from"`; Input json.RawMessage `json:"input"`; CachedInput json.RawMessage `json:"cached_input,omitempty"`; Output json.RawMessage `json:"output"` }`
  - `type PriceTable struct { Currency string `json:"currency"`; Prices []PriceVersion `json:"prices"`; UpdatedAt *string `json:"updated_at"` }`
  - `const AuditPriceUpdate = "usage_price_update"`（审计 action 名，handler 用）
  - `ErrInvalidPrices`
  - `func (s *Service) Prices() PriceTable`；`func (s *Service) SetPrices(p PriceTable) (PriceTable, error)`（校验全部→整体替换→盖章 updated_at→落盘；失败返回原表不动）
  - 内部：`validatePriceTable`、`validCurrency`、`validPriceNumber(lit string) (float64, bool)`（数字字面量正则 + 0..1,000,000 + ≤6 位小数）、`priceView`（内存快照 + `versionFor(model, day)`、`rowCost(model, day, prompt, cached, completion) (float64, bool)`）、`round8`

**步骤**（校验规则与金额公式逐条对照 api.md「价格表」「金额」两节与参考 prices.go；金额公式 `((prompt−cached)×input + cached×cached_input + completion×output)/1e6`，行金额先 round8 再求和）：

- [ ] **Step 1: 写失败测试**（从参考 prices_test.go 移植关键用例）：初始空表（CNY/空/updated_at null，从未落盘时 LoadPrices 返回 !ok）；校验矩阵——币种非 3 位大写、模型名空/201 字节/带空白前缀（不裁剪）、日期非 YYYY-MM-DD、`(model,from)` 重复、`"2"`(字符串)/`true`/`null`/显式 `cached_input:null` 拒、7 位小数拒、负数拒、2,000 项边界；原子性——一项非法整份不生效且 `Prices()` 不变；`cached_input` 缺席补齐等于 input；`versionFor` 取「不晚于该日的最后一个」，之前无版本未定价；`rowCost` 8 位小数；排序 model 升序再 effective_from 升序。
- [ ] **Step 2:** `go test ./internal/tokenmeter/` → FAIL
- [ ] **Step 3:** 实现 prices.go（SetPrices 在 priceMu 写锁内替换内存快照 + SavePrices 落盘；Prices 读锁）
- [ ] **Step 4:** `go test ./internal/tokenmeter/` → PASS
- [ ] **Step 5:** `git commit -m "feat(tokenmeter): versioned price table with atomic validation"`

### Task 4: 读模型 Report

**Files:**
- Create: `internal/tokenmeter/report.go`
- Create: `internal/tokenmeter/report_test.go`

**Interfaces:**
- Consumes: Store.Rollups、priceView、Options.Projects、Legacy（见 Task 6 的 `type Legacy struct { Calls, PromptTokens, CompletionTokens, TotalTokens int }` + JSON 标签 `calls/prompt_tokens/completion_tokens/total_tokens`）。
- Produces（JSON 形状照 api.md §1 逐字段，字段名不可改）:
  - `type Query struct { From, To, ProjectID, Bucket string }`
  - `func (s *Service) Report(q Query) (Report, error)`
  - `Report` 及 `Aggregate{Calls, PromptTokens, CachedTokens, CacheWriteTokens, CompletionTokens, ReasoningTokens, TotalTokens int; Cost *float64; UnpricedCalls, UnpricedTokens int}`、`Grouped{Measured, Estimated Aggregate}`、`ProjectUsage{ProjectID, Name *string, ProjectDeleted bool, LastUsedAt *string, Grouped}`、`ModelUsage`、`KindUsage`、`UnpricedModel`、`BucketUsage{Bucket string; Grouped}`
  - 错误：`ErrBadRange`、`ErrRangeTooLarge`、`ErrBadBucket`、`ErrUnknownProject`

**步骤**（区间/排序/补零规则照 api.md「字段语义」「列表与排序」「时间」三节；聚合在 Go 内存做——`Rollups` 拉区间行后逐行 addGrouped，与参考 report.go:144-265 一致）：

- [ ] **Step 1: 写失败测试**（注入时钟造数，从参考 report_test.go 移植关键用例）：合计与各维度逐项对账（totals = projects/models/kinds/series 求和，cost 同）；零用量项目补零行；已删项目（Projects 闭包不含但 rollup 有行）name=null + project_deleted=true；带 project_id 过滤时 projects 恰一行、不存在且无用量 → ErrUnknownProject；from 省略回填最早用量日、无用量等于 to；`from` 晚于 to（含 to 缺省今天之后）→ ErrBadRange；显式 from 相差 3,659 天允许、3,660 天 → ErrRangeTooLarge（省略 from 不检查）；bucket=month 按 `"2006-01"` 分桶且空桶补零不缺项；未定价行进 unpriced_calls/tokens、部分未定价组 cost 非 null 且 unpried>0；估算组 cost 恒 null 且 unpriced 恒 0（本仓库恒零实测，但形状必须在）；cached_input 缺省时金额按 input 计；kinds 固定三项按 analysis/chain_analysis/orchestration 排序。
- [ ] **Step 2:** `go test ./internal/tokenmeter/` → FAIL
- [ ] **Step 3:** 实现 report.go
- [ ] **Step 4:** `go test ./internal/tokenmeter/` → PASS
- [ ] **Step 5:** `git commit -m "feat(tokenmeter): aggregated usage report with priced/unpriced split"`

### Task 5: 明细下钻 Entries

**Files:**
- Create: `internal/tokenmeter/entries.go`
- Create: `internal/tokenmeter/entries_test.go`
- Modify: `internal/tokenmeter/store.go`（EntryFilter 定稿）

**Interfaces:**
- Consumes: Store.QueryEntries/EntryByID/Retention、priceView.rowCost。
- Produces:
  - `type EntryFilter struct { From, To, ProjectID, Kind, Model, Actor string; Before int64; Limit int }`
  - `type EntryQuery struct { From, To, ProjectID, Kind, Model, Actor, Before string; Limit int }`（字符串入、模块内转 EntryFilter）
  - `type EntryPage struct { Entries []EntryOut `json:"entries"`; NextBefore *string `json:"next_before"`; Retained int `json:"retained"`; RetainedSince *string `json:"retained_since"` }`
  - `EntryOut` JSON 字段照 api.md §2（id 字符串化、created_at、project_id、kind、actor、run_id、title、model、六计数、total_tokens、estimated、cost）
  - `ErrBadQuery`、`ErrBadCursor`；`func (s *Service) Entries(q EntryQuery) (EntryPage, error)`

**步骤**（过滤先 TrimSpace 再精确匹配；kind 必须三枚举之一；limit 缺省 50、显式必须 1..200；before 必须命中现存明细 id——**被淘汰的 id 也算 bad_cursor**）：

- [ ] **Step 1: 写失败测试**（从参考 entries_test.go 移植）：过滤值裁剪后精确匹配（`" glm"` 不命中）；未知 kind → ErrBadQuery；limit 0/非整数/201 → ErrBadQuery；游标翻页 next_before 恰在「还有更早匹配」时非空；`before` 指向**已淘汰**的 id → ErrBadCursor；retained/retained_since 全局不随过滤变化、空台账时 0/null；每条 cost 按当天适用单价、估算与未定价为 null。
- [ ] **Step 2:** `go test ./internal/tokenmeter/` → FAIL
- [ ] **Step 3:** 实现 entries.go（`QueryEntries` 取 limit+1 条判 hasMore）
- [ ] **Step 4:** `go test ./internal/tokenmeter/` → PASS
- [ ] **Step 5:** `git commit -m "feat(tokenmeter): entry drilldown with cursor paging and retention info"`

### Task 6: 历史未归属迁移（两步落盘 + 幂等）

**Files:**
- Create: `internal/tokenmeter/legacy.go`
- Create: `internal/tokenmeter/legacy_test.go`
- Modify: `internal/tokenmeter/tokenmeter.go`（New 装配段调用装载与迁移）

**Interfaces:**
- Consumes: Store.LoadLegacy/SaveLegacy/LegacySource/DeleteLegacySourceRow、LegacyRow。
- Produces: `type Legacy struct { Calls int `json:"calls"`; PromptTokens int `json:"prompt_tokens"`; CompletionTokens int `json:"completion_tokens"`; TotalTokens int `json:"total_tokens"` }`；`Report.Legacy` 字段直读该合计。

**步骤**（两步落盘语义：每条先 `SaveLegacy(含本条)` 落盘成功，再 `DeleteLegacySourceRow(本条)`；中断最多重计一条不丢一条。SQLite 侧每调用即一事务，天然满足；memStore 侧按同样顺序调用以便崩溃注入测试）：

- [ ] **Step 1: 写失败测试**（从参考 legacy_test.go 移植）：预置 3 行旧记录 → 迁移后合计=三行之和且源清空；重复 New（第二次装配）合计不变；`Calls<=0` 按 1 计；崩溃注入（SaveLegacy 第 2 次失败）→ 前两条已折、第 2 条可能重计一次、第 3 条原样保留；DeleteLegacySourceRow 失败 → 合计已含本条且源记录保留；坏数字（负数/非整数）跳过并保留原记录。
- [ ] **Step 2:** `go test ./internal/tokenmeter/` → FAIL
- [ ] **Step 3:** 实现 legacy.go + New 装配段（装载持久化合计 → 有源则逐条折算；全部失败只留日志不挡启动）
- [ ] **Step 4:** `go test ./internal/tokenmeter/` → PASS
- [ ] **Step 5:** `git commit -m "feat(tokenmeter): legacy usage fold with two-phase persistence"`

### Task 7: SQLite Store + DDL + 迁移接线 + 拆除旧写路径

**Files:**
- Create: `internal/database/tokenmeter_store.go`（`type TokenMeterStore struct{ db *DB }`，实现 tokenmeter.Store）
- Modify: `internal/database/database.go`（initTables 加 4 张表 DDL；**:1019** 的 `BackfillModelTokenUsageFromProcessDetails()` 调用替换为 legacy 迁移钩子）
- Modify: `internal/database/conversation.go:1353`（删除 `maybeRecordModelTokenUsage` 调用）
- Modify: `internal/database/model_token_usage.go`（删除 `maybeRecordModelTokenUsage`、`UpsertModelTokenUsage`、`BackfillModelTokenUsageFromProcessDetails`；保留建表 DDL 引用与 `GetModelTokenUsageStats`/`ListModelTokenUsage` 至 Task 10 一并删除——本任务结束时要编译通过）
- Test: `internal/database/tokenmeter_store_test.go` **不做本机测试**（CGO）；以构建+分包计数为验证

**Interfaces:**
- Consumes: Task 2 的 Store 接口、Task 6 的 LegacyRow。
- Produces:
  - `func NewTokenMeterStore(db *DB) *TokenMeterStore`
  - DDL（加入 initTables，全部 `IF NOT EXISTS`）：`usage_entries(id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, project_id TEXT, kind TEXT, actor TEXT, run_id TEXT, title TEXT, model TEXT, prompt_tokens INTEGER, cached_tokens INTEGER, cache_write_tokens INTEGER, completion_tokens INTEGER, reasoning_tokens INTEGER, total_tokens INTEGER, estimated INTEGER)`；`usage_rollups(day TEXT, project_id TEXT, kind TEXT, model TEXT, estimated INTEGER, calls INTEGER, …六计数…, updated_at TEXT, PRIMARY KEY(day, project_id, kind, model, estimated))`；`model_prices(id INTEGER PRIMARY KEY CHECK(id=1), doc TEXT, updated_at TEXT)`；`usage_meta(key TEXT PRIMARY KEY, doc TEXT)`
  - 迁移钩子 `func (db *DB) MigrateLegacyTokenUsage() error`：逐行读 `model_token_usage`（列 model_calls/prompt_tokens/completion_tokens/total_tokens，calls 取 `max(model_calls,1)`）→ 经 Store 的 SaveLegacy/DeleteLegacySourceRow 两步折叠。**回填调用必须删除**：`maybeRecord` 实时路径 + `Backfill…` 启动调用一并拆除后，表不再有新行，`MigrateLegacyTokenUsage` 只需在表非空时执行（`SELECT COUNT(*)`，0 则跳过，幂等）。
  - 索引：`usage_entries(created_at)`、`usage_rollups(day, project_id)`

**步骤：**

- [ ] **Step 1:** 实现 4 张表 DDL + 索引（照 database.go:220-243 的既有建表风格）与 `MigrateLegacyTokenUsage`（替换 database.go:1019-1021 位置，失败 `Warn` 不挡启动——照 :998-1001 先例）
- [ ] **Step 2:** 实现 TokenMeterStore 全部方法：`RecordUsage` 单事务（INSERT 明细 → DELETE 超限最旧（`id NOT IN (SELECT id ... ORDER BY id DESC LIMIT ?)`）→ UPSERT 汇总 `ON CONFLICT(day,project_id,kind,model,estimated) DO UPDATE SET calls=calls+excluded.calls, …, updated_at=excluded.updated_at`，day= created_at 前 10 位）；`Rollups`（`WHERE day BETWEEN ? AND ?` + 可选 project_id）；`QueryEntries`（`ORDER BY id DESC LIMIT ?`，`before` → `id < ?`）；`EntryByID`；`Retention`（COUNT + MIN(created_at)）；`LoadPrices/SavePrices`（doc=JSON 文本，首次 Save 时 INSERT id=1）；`LoadLegacy/SaveLegacy`（usage_meta key='legacy'）；`LegacySource/DeleteLegacySourceRow`（model_token_usage 按 id）
- [ ] **Step 3:** 拆除旧写路径：conversation.go:1353 调用 + model_token_usage.go 三个函数 + database.go:1019 回填调用
- [ ] **Step 4:** 验证：`go build ./...` 通过；`go vet ./internal/database/ ./internal/tokenmeter/` 无新告警；`go test ./internal/database/ 2>&1 | tail -5` FAIL 数与 Task 1 记录的基线一致（不新增）
- [ ] **Step 5:** `git commit -m "feat(database): sqlite tokenmeter store, DDL, legacy migration; retire old usage write path"`

### Task 8: 归属强制（决策①）+ 对话链路逐调用记账

**Files:**
- Modify: `internal/handler/multi_agent_prepare.go`（prep 强制校验 + 构造记账闭包）
- Modify: `internal/handler/eino_single_agent.go`、`internal/handler/multi_agent.go`（4 个入口把闭包传进运行）
- Modify: `internal/handler/agent.go`（AgentHandler 加 `tokenMeter` 字段 + `SetTokenMeter`；批任务与机器人入口同样强制）
- Modify: `internal/handler/batch_queue_executor.go`、`internal/handler/robot.go`（入口强制：无有效绑定即拒）
- Modify: `internal/multiagent/eino_adk_run_loop.go`（`einoADKRunLoopArgs` 加 `UsageRecorder func(*schema.TokenUsage)`）
- Modify: `internal/multiagent/eino_run_event_drain.go`（drain config 透传；`newEinoRunUsageAccumulator` 加记录回调）
- Modify: `internal/multiagent/eino_run_usage_accumulator.go`（`AddUsage` 成功累加后调 recorder）
- Modify: `internal/app/app.go`（装配：`meter := tokenmeter.New(database.NewTokenMeterStore(db), tokenmeter.Options{Projects: …ListProjects…})`；`agentHandler.SetTokenMeter(meter)`；attackChainHandler 同——为 Task 9 备好）
- Create: `internal/handler/usage_attribution.go`（共享校验与映射纯函数）
- Test: `internal/handler/usage_attribution_test.go`、`internal/multiagent/eino_run_usage_accumulator_test.go`（扩展）

**Interfaces:**
- Consumes: tokenmeter.Service.Record、tokenmeter.Entry/Kind/Usage；`database.GetConversationProjectID`、`database.GetProject`。
- Produces:
  - `type UsageAttributionError struct { Kind string; Message string }`，`func (e *UsageAttributionError) Error() string`；构造器 `usageAttributionMissing()`（`project_required` /「必须指明用量归属项目：请先为对话绑定项目或设置 config.project.default_project_id」）、`usageAttributionNotFound(id)`（`project_not_found` /「项目不存在」）
  - `func kindFromOrchMode(orchMode string) tokenmeter.Kind`（`"eino_single"` → KindAnalysis，其余 → KindOrchestration）
  - `func usageErrorPayload(err error) gin.H`（非流式 400 JSON：`{"error":…, "error_kind":…}`）
  - 运行侧接缝：`einoADKRunLoopArgs.UsageRecorder` 非空时，`AddUsage` 每次成功调用都执行 `recorder(u)`；recorder 闭包在 prep 处构造：`ProjectID=对话绑定项目`、`Actor=会话用户名`（机器人/批任务用各自身份，无则 `anonymous`）、`RunID=prep.AssistantMessageID`、`Title=请求消息前 50 字`、`Model=args.ModelName`、`Kind=kindFromOrchMode(orchMode)`

**强制规则（本仓库原生化语义）：**
- `prepareMultiAgentSession` 在对话解析完成后（multi_agent_prepare.go:92 附近）、加载历史/调用模型之前：取对话绑定项目；空白 → `project_required`；非空但 `GetProject` 失败 → `project_not_found`。新对话用 `effectiveProjectID` 的结果同规则校验（空→拒）。
- 流式入口（eino_single_agent.go:94、multi_agent.go:111）：prep 失败时**尚未写过任何 SSE 数据**，直接 `c.JSON(400, usageErrorPayload(err))` 返回；非流式入口（:432/:451）同样 400。其余 prep 错误沿用现状。
- 批任务（batch_queue_executor.go:333-336）与机器人（robot.go:271 / agent.go:808-811 清空 projectID 的分支）：启动运行前同规则强制，批队列任务失败标记为该任务失败而非整队列。
- 运行侧第二层（用户故事 9）：recorder 构造时已含项目；若闭包内项目为空（理论不应发生），跳过记账并 `logger.Warn`——不产生无归属用量。

**步骤：**

- [ ] **Step 1: 写失败测试**：`usage_attribution_test.go`——kind 映射表（eino_single→analysis；deep/plan_execute/supervisor/其他→orchestration）；错误构造器的 kind 与文案；`usageErrorPayload` 形状。`eino_run_usage_accumulator_test.go` 扩展——注入 fake recorder：`AddUsage` 有效时恰调一次且 Entry 字段来自闭包、无效/空 usage 不调、与 EmitOnce 汇总互不影响。
- [ ] **Step 2:** `go test ./internal/handler/ ./internal/multiagent/` 中新增用例 FAIL（分包跑，见 Global Constraints）
- [ ] **Step 3:** 实现 handler 侧（SetTokenMeter、prep 强制、4 入口闭包穿透、batch/robot 强制）与 multiagent 侧（args/drain/accumulator 三处透传）
- [ ] **Step 4:** `go test ./internal/multiagent/` PASS；`go test ./internal/handler/ 2>&1 | grep -c FAIL` 与基线一致（新增测试全绿）
- [ ] **Step 5:** 代码注释写明盲区（Global Constraints 清单）与「estimated 恒 false、cache_write 恒 0」口径
- [ ] **Step 6:** `git commit -m "feat(attribution): require project binding for agent runs; per-call usage recording"`

### Task 9: 攻击链记账（决策③）——builder 补 chain_analysis

**Files:**
- Modify: `internal/attackchain/builder.go`（:833 响应结构补 usage 解析；Builder 加 `recorder` 字段）
- Modify: `internal/handler/attackchain.go`（GetAttackChain :56 与 RegenerateAttackChain :124：强制对话绑定项目 + 传 actor/构建 recorder）
- Modify: `internal/app/app.go`（builder 构造处传 recorder——attackChainHandler 装配线）
- Test: `internal/attackchain/builder_usage_test.go`

**Interfaces:**
- Consumes: tokenmeter.Entry{Kind: KindChainAnalysis}；builder 的 `db.GetConversationProjectID`。
- Produces:
  - `func parseChatCompletionUsage(body []byte) (promptTokens, cachedTokens, completionTokens, reasoningTokens, totalTokens int, ok bool)`（解析 OpenAI 兼容 usage：`prompt_tokens_details.cached_tokens`、`completion_tokens_details.reasoning_tokens`，任一缺失计 0）
  - `Builder` 新字段 `RecordChainUsage func(e tokenmeter.Entry)`（nil=不记账）；`callAIForChainGeneration` 成功后解析 usage 并记账：`ProjectID=对话绑定项目`、`Actor=handler 传入`、`RunID=本次生成标识（conversationId+"-regen" 或 handler 传入的短 uuid）`、`Title="攻击链 AI 分析"`、`Model=b.openAIConfig.Model`、`TotalTokens` 缺失时 prompt+completion 补齐
- 强制：两个 handler 在调 builder 前校验对话绑定项目（复用 Task 8 的 `UsageAttributionError` 映射），未绑定 → 400 `project_required`（Get/Regenerate 都是 JSON 端点）。

**步骤：**

- [ ] **Step 1: 写失败测试**：parseChatCompletionUsage 表驱动——完整 usage / 无 details / 缺 usage（ok=false）/ 顶层 `prompt_cache_hit_tokens` 回退（api.md 允许的部分网关回退口径：无 details 时用它作 cached）。
- [ ] **Step 2:** `go test ./internal/attackchain/` FAIL → 实现 parse + builder 记账 + handler 强制与传参
- [ ] **Step 3:** `go test ./internal/attackchain/` PASS
- [ ] **Step 4:** `git commit -m "feat(attackchain): account chain analysis usage (kind=chain_analysis)"`

### Task 10: HTTP 层——4 端点实现、路由替换、旧端点与 RBAC 收尾

**Files:**
- Create: `internal/handler/usage.go`（UsageHandler + 4 handler + writeUsageError 移植）
- Create: `internal/handler/usage_test.go`（fake meter 接口测试）
- Modify: `internal/app/app.go`（:1037-1040 四个 Stub 换真 handler；删 :1057 `GET /usage/tokens`、:1061 `GET /conversations/:id/token-usage`；装配 usageHandler）
- Delete: `internal/handler/token_usage.go`
- Modify: `internal/security/rbac_middleware.go`（删 :121-122 `/usage/tokens` 特例及其顺序注释）
- Modify: `internal/security/rbac_middleware_reserved_test.go`（删两条旧路由回归断言——它们已不存在）
- Modify: `internal/database/rbac.go`（`grantSystemRolePermissions` :375-394：把 `usage:write` 加入 Operator 排除名单，使 `PUT /api/usage/prices` 仅管理员——api.md 访问控制要求；`usage:read` 保持 viewer/operator 可见）
- Modify: `internal/database/model_token_usage.go`（删 `GetModelTokenUsageStats`/`ListModelTokenUsage` 及残留辅助——文件瘦身到只剩 DDL 引用；或整文件并入 database.go 后删除）
- Modify: `internal/database/model_token_usage_test.go`（删除对应已删函数的 DB 测试——本机本就 FAIL 的基线测试，删除后 FAIL 数应**下降**，记录新基线）

**Interfaces:**
- Consumes: tokenmeter 全部读侧 API。
- Produces:
  - `func NewUsageHandler(meter TokenMeter, logger *zap.Logger) *UsageHandler`
  - `type TokenMeter interface { Report(tokenmeter.Query) (tokenmeter.Report, error); Entries(tokenmeter.EntryQuery) (tokenmeter.EntryPage, error); Prices() tokenmeter.PriceTable; SetPrices(tokenmeter.PriceTable) (tokenmeter.PriceTable, error) }`（handler 依赖此接口，tokenmeter.Service 天然实现，测试用 fake）
  - 路由：`GET /usage` → UsageReport、`GET /usage/entries` → UsageEntries、`GET /usage/prices` → UsageGetPrices、`PUT /usage/prices` → UsagePutPrices（路径与 P1 预留一致，仅换 handler）
  - 错误映射（照参考 httpapi/usage.go:116-141）：ErrUnknownProject→404（无 error_kind）、ErrInvalidPrices→400 invalid_prices、ErrBadQuery→400 bad_query、ErrBadCursor→400 bad_cursor、ErrBadRange→400 bad_range、ErrBadBucket→400 bad_bucket、ErrRangeTooLarge→400 range_too_large、其余→500
  - PUT 成功后审计：`h.audit.RecordOK(c, "usage", tokenmeter.AuditPriceUpdate, "更新模型单价表", "prices", "", detail)`（detail 含 currency 与条数）

**步骤：**

- [ ] **Step 1: 写失败测试**（fake meter，无 DB）：Report 200 形状与 error_kind 矩阵（bad_range/range_too_large/bad_bucket/404）；Entries 400 bad_query/bad_cursor 与 200 形状；GET prices 200；PUT prices 成功 200 + fake audit 恰记一次 `usage_price_update`、任一非法 400 且 fake audit 零次、请求体不可解析 400 invalid_prices；非流式归属错误形状（与 Task 8 一致）。
- [ ] **Step 2:** `go test ./internal/handler/ -run TestUsage` FAIL → 实现 usage.go + 路由替换 + 删除清单执行
- [ ] **Step 3:** `go test ./internal/handler/ 2>&1 | grep -c FAIL` ≤ 基线（删除 model_token_usage DB 测试后应下降）；`go test ./internal/security/ 2>&1 | grep -c FAIL` ≤ 基线
- [ ] **Step 4:** `grep -rn "usage/tokens\|token-usage" internal/ web/` 仅剩历史文档命中，无代码引用
- [ ] **Step 5:** `git commit -m "feat(usage): implement /api/usage* endpoints; retire legacy token endpoints; admin-only price writes"`

### Task 11: 前端两处调用（决策②）

**Files:**
- Modify: `web/static/js/dashboard.js`（:165 调用 + :710-731 `renderDashboardTokenUsage` 适配）
- Modify: `web/static/js/chat.js`（:6353 `hydrateConversationTokenUsage` 改读 `/api/usage/entries` 按 `run_id` 映射；`normalizeAssistantTurnTokenUsage` :4952 适配 snake_case 字段）

**改动口径（保持最小，不重排 UI）：**
- dashboard.js:165 → `/api/usage?from=<今天-6天>&to=<今天>`（`dashboardProjectScopedUrl` 追加的 `project_id` 参数新端点原生支持）；`renderDashboardTokenUsage` 改读 `totals.measured.totalTokens/modelCalls`，KPI 卡与文案不变（`today` 子卡改用 `series` 最后一桶或另行计算 `to=今天&from=今天`——**用后者**：补一次 `from=今天&to=今天` 的轻量请求，或直接在 totals 上按 series 最后桶取值；选**series 最后桶**，零额外请求）。
- chat.js:6353 → `GET /api/usage/entries?from=<对话首条消息日期>&to=<今天>&limit=200`；按 `run_id`（=助手消息 ID）分组映射到消息 DOM；`estimated` 条目照常展示；保留 `next_before` 翻页直到取完或上限 3 页（防止老对话全量拉取）。字段名 `prompt_tokens/cached_tokens/...`（snake_case）在 normalize 处适配；`messageId` 判据换成 `run_id`。
- 回归保护：`grep -rn "usage/tokens\|conversations.*token-usage" web/static/js/` 零命中。

**步骤：**

- [ ] **Step 1:** 改 dashboard.js 两处（调用 + 渲染取值路径）
- [ ] **Step 2:** 改 chat.js（hydrate 函数整体替换 + normalize 字段适配 + run_id 分组）
- [ ] **Step 3:** 验证：`node --check web/static/js/dashboard.js && node --check web/static/js/chat.js`（本机有 node 则跑；无则跳过并注明）；`grep` 回归零命中
- [ ] **Step 4:** `git commit -m "feat(web): dashboard and chat read new usage endpoints"`

### Task 12: 全量回归、CHANGELOG、版本与收尾

**Files:**
- Modify: `CHANGELOG.md`（v1.7.21 小节：新端点、归属强制【破坏性变更：未绑定对话无法运行 agent；旧 Token 端点删除】、迁移说明【model_token_usage 折入历史未归属】、已知盲区清单、运维注意【default_project_id】）
- Modify: `config.example.yaml`（`version: v1.7.21`）

**步骤：**

- [ ] **Step 1:** `go build ./... && go vet ./...` 零新告警
- [ ] **Step 2:** `go test ./internal/tokenmeter/ ./internal/multiagent/ ./internal/attackchain/ ./internal/handler/ ./internal/security/ ./internal/database/ ./internal/config/ ./internal/app/ ./internal/project/` 分包跑，逐包记录 FAIL 数与 Task 1 基线对照（预期：tokenmeter 0；multiagent/attackchain 全绿或=基线；handler ≤ 基线−删除的 DB 测试数；其余=基线）
- [ ] **Step 3:** CHANGELOG + version bump
- [ ] **Step 4:** `git commit -m "v1.7.21: project-level token metering backend"`（含 Co-Authored-By 行）
- [ ] **Step 5:** 汇报：变更摘要 + 分包对照表 + 待用户做的 Linux 冒烟清单（升级路径：老库自动迁移 legacy → 验证 /api/usage legacy 字段；未绑定对话的报错文案；dashboard/chat 两页数据；PUT prices 审计落库；RBAC viewer 可读 / operator PUT 得 403）

## Self-Review 结论

- **Spec 覆盖**：api.md §1-4 端点→Task 4/5/3/10；归属四入口→Task 8（对话类）+Task 9（链分析）；明细/汇总/价格数据形状→Task 2/3/7；迁移→Task 6/7；契约样例（本仓库无 contract 夹具机制，以 handler 测试形状断言替代）；审计→Task 10；访问控制→Task 10（rbac.go 排除名单）；前端影响→Task 11。本仓库不存在的原版端点（/api/ai/analyze 等）无对应任务——原生化映射已在 Architecture 说明。
- **类型一致性**：Kind/Entry/Usage 定义于 Task 1，Task 2-10 全部引用；Store 接口一次定义（Task 2），Task 7 实现同一接口；Legacy 定义提前到 Task 6 供 Task 4 引用。
- **盲区如实声明**：摘要/plan_execute planner 等 9 处不入账（决策③），estimated/cache_write 口径恒定值，均已写进 Global Constraints 与 Task 8 注释要求。
