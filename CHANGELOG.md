# Changelog

## v1.7.21（2026-12-14）

### 项目级 Token 计量（新功能）

按冻结契约 `project-token-usage/api.md` 实现完整的用量归集与金额估算，`/api/usage*` 4 条预留端点（v1.7.20 501）全部替换为真实现：

- **新模块 `internal/tokenmeter`**：台账明细（每次成功模型调用一条，保留最近 10,000 条）、按天用量汇总（不设上限）、按生效日期版本化的单价表、历史未归属迁移、聚合读模型与明细下钻。金额 = 用量 × 当天适用单价，查询时派生（改价不回溯，补录历史价格自动生效）。
- **新端点**：`GET /api/usage`（区间合计/项目/模型/用途拆分/时间序列，实测与估算分列，未定价单列）、`GET /api/usage/entries`（明细下钻：过滤+游标分页+保留信息）、`GET /api/usage/prices`（所有登录角色）、`PUT /api/usage/prices`（整体替换，仅管理员，审计留痕 `usage_price_update`）。
- **归属强制【破坏性变更】**：对话必须绑定现有项目才允许运行 agent——AI 分析（eino_single）、AI 编排（deep/plan_execute/supervisor）、机器人会话、批量任务、攻击链 AI 分析全部在调用模型前校验，未绑定返回 400 `project_required`，项目不存在返回 400 `project_not_found`。**升级注意**：未设置 `config.project.default_project_id` 的部署，存量未绑定对话在升级后将无法运行 agent，需先绑定项目或配置默认项目。
- **逐调用记账**：每次成功的模型调用立即归属入账（项目/发起人/运行标识=助手消息 ID/用途/模型），失败调用不记账。
- **迁移**：升级前 `model_token_usage` 表的存量在启动时逐条折为一条「历史未归属」合计（两步落盘：最多重计一条、绝不丢一条），此后该表只读。
- **价格表仅管理员可写**：`usage:write` 权限不再授予 Operator 系统角色（`usage:read` 保持观察员可读）。

### 下线端点【破坏性变更】

- `GET /api/usage/tokens`、`GET /api/conversations/:id/token-usage` 删除（由 `/api/usage*` 取代）。前端 dashboard KPI 与聊天消息用量徽标已改读新端点。

### 已知盲区（不入账，决策③）

以下模型调用不进台账（无对话归属语义或框架限制，后续版本评估）：

- 摘要子模型（Eino summarization 库内 Generate，事件无输出被跳过）
- plan_execute 的 planner/replanner（Eino 预置重建消息丢 usage）
- FOFA 自然语言解析、HITL 代审 LLM、连通性测试（config test-openai/vision）
- Vision 工具分析、工作流草稿生成、知识库 MultiQuery 改写
- 工作流节点运行（workflow/nodes.go，无对话归属语义）

### 口径说明

- `estimated` 恒 false（本仓库无 mock 模式，全部为供应商实测）
- `cache_write_tokens` 恒 0（Eino schema.TokenUsage 无该字段，契约语义「供应商没有报告时为 0」）
- 明细 `model` 取运行配置的主模型名（Eino ResponseMeta 不含逐调用模型名）

## v1.7.20（2026-12-11）

- P1 皮肤级改造（HeroUI 皮肤、导航 Token 计量/源码审计、4 新功能栏、6 占位页、18 预留端点、RBAC 12 权限）
- M1 凭证掩码 + 保存保持原值；M2 `${VAR}` 环境变量注入；M3 `project.enabled` 缺省开启；M4 启动告警
- 上游 i18n 缺键 `rbac.resourceTypes.asset` 修复

## v1.7.18（2026-12-10）

- 全仓改名 CyberStrikeAI → LinkSec_AutoTest_AI（文本零残留）、logo/前端/模块名/GitHub 链接替换、Go module `cyberstrike-ai` → `linksec-ai`
