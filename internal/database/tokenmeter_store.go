package database

// TokenMeterStore 是 tokenmeter.Store 的 SQLite 生产实现：模块拥有全部
// 台账逻辑（校验、汇总、价格、读模型），本类型只做读写原语。
//
// 一次 RecordUsage 在单个事务里原子完成「写明细 + 按
// 日期/项目/用途/模型/是否估算 upsert 累加 + 淘汰超出保留上限的最旧明细」。
// 明细 id 用 AUTOINCREMENT：键按时间递增，键序即逻辑时间序（淘汰、游标
// 分页与保留信息都依赖这一点）。价格表与历史未归属合计各存为单条 JSON
// 文档；历史未归属的源记录直接读 model_token_usage 旧表（升级前的写路径
// 已拆除，表只读不写，迁移见 MigrateLegacyTokenUsage）。

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"linksec-ai/internal/tokenmeter"
)

// NewTokenMeterStore 包装 DB 为 tokenmeter.Store。保留上限由装配方
// （tokenmeter.New 的 Options.MaxEntries 归一后）注入；0 取模块默认。
func NewTokenMeterStore(db *DB, maxEntries int) *TokenMeterStore {
	if maxEntries <= 0 {
		maxEntries = tokenmeter.DefaultMaxEntries
	}
	return &TokenMeterStore{db: db, maxEntries: maxEntries}
}

// TokenMeterStore 实现 tokenmeter.Store。
type TokenMeterStore struct {
	db         *DB
	maxEntries int
}

// RecordUsage 单事务：写明细 → UPSERT 汇总行 → 淘汰超限最旧。
func (s *TokenMeterStore) RecordUsage(e tokenmeter.StoredEntry) (int64, error) {
	if s.db == nil {
		return 0, fmt.Errorf("database is nil")
	}
	day := ""
	if len(e.CreatedAt) >= 10 {
		day = e.CreatedAt[:10]
	}
	estimated := 0
	if e.Usage.Estimated {
		estimated = 1
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("开启事务失败: %w", err)
	}
	defer tx.Rollback()

	var id int64
	if err := tx.QueryRow(`
INSERT INTO usage_entries (
	created_at, project_id, kind, actor, run_id, title, model,
	prompt_tokens, cached_tokens, cache_write_tokens, completion_tokens, reasoning_tokens, total_tokens, estimated
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		e.CreatedAt, e.ProjectID, string(e.Kind), e.Actor, e.RunID, e.Title, e.Model,
		e.Usage.PromptTokens, e.Usage.CachedTokens, e.Usage.CacheWriteTokens,
		e.Usage.CompletionTokens, e.Usage.ReasoningTokens, e.Usage.TotalTokens, estimated,
	).Scan(&id); err != nil {
		return 0, fmt.Errorf("写入台账明细失败: %w", err)
	}
	if _, err := tx.Exec(`
INSERT INTO usage_rollups (
	day, project_id, kind, model, estimated, calls,
	prompt_tokens, cached_tokens, cache_write_tokens, completion_tokens, reasoning_tokens, total_tokens, updated_at
) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(day, project_id, kind, model, estimated) DO UPDATE SET
	calls = calls + 1,
	prompt_tokens = prompt_tokens + excluded.prompt_tokens,
	cached_tokens = cached_tokens + excluded.cached_tokens,
	cache_write_tokens = cache_write_tokens + excluded.cache_write_tokens,
	completion_tokens = completion_tokens + excluded.completion_tokens,
	reasoning_tokens = reasoning_tokens + excluded.reasoning_tokens,
	total_tokens = total_tokens + excluded.total_tokens,
	updated_at = excluded.updated_at`,
		day, e.ProjectID, string(e.Kind), e.Model, estimated,
		e.Usage.PromptTokens, e.Usage.CachedTokens, e.Usage.CacheWriteTokens,
		e.Usage.CompletionTokens, e.Usage.ReasoningTokens, e.Usage.TotalTokens, e.CreatedAt,
	); err != nil {
		return 0, fmt.Errorf("累加用量汇总失败: %w", err)
	}
	if maxEntries := s.maxEntries; maxEntries > 0 {
		if _, err := tx.Exec(`
DELETE FROM usage_entries WHERE id NOT IN (
	SELECT id FROM usage_entries ORDER BY id DESC LIMIT ?
)`, maxEntries); err != nil {
			return 0, fmt.Errorf("淘汰超限明细失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("提交记账事务失败: %w", err)
	}
	return id, nil
}

// Rollups 返回 day 两端含、可选项目过滤的汇总行。
func (s *TokenMeterStore) Rollups(from, to, projectID string) ([]tokenmeter.RollupRow, error) {
	if s.db == nil {
		return nil, fmt.Errorf("database is nil")
	}
	where := " WHERE 1=1"
	args := []interface{}{}
	if from != "" {
		where += " AND day >= ?"
		args = append(args, from)
	}
	if to != "" {
		where += " AND day <= ?"
		args = append(args, to)
	}
	if projectID != "" {
		where += " AND project_id = ?"
		args = append(args, projectID)
	}
	rows, err := s.db.Query(`
SELECT day, project_id, kind, model, estimated, calls,
	prompt_tokens, cached_tokens, cache_write_tokens, completion_tokens, reasoning_tokens, total_tokens, updated_at
FROM usage_rollups`+where+` ORDER BY day ASC`, args...)
	if err != nil {
		return nil, fmt.Errorf("查询用量汇总失败: %w", err)
	}
	defer rows.Close()
	out := []tokenmeter.RollupRow{}
	for rows.Next() {
		var r tokenmeter.RollupRow
		var kind string
		var estimated int
		if err := rows.Scan(&r.Day, &r.ProjectID, &kind, &r.Model, &estimated, &r.Calls,
			&r.PromptTokens, &r.CachedTokens, &r.CacheWriteTokens, &r.CompletionTokens,
			&r.ReasoningTokens, &r.TotalTokens, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("扫描用量汇总失败: %w", err)
		}
		r.Kind = tokenmeter.Kind(kind)
		r.Estimated = estimated != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// QueryEntries 按 EntryFilter 从新到旧取一页（至多 f.Limit 条）+ hasMore。
func (s *TokenMeterStore) QueryEntries(f tokenmeter.EntryFilter) ([]tokenmeter.StoredEntry, bool, error) {
	if s.db == nil {
		return nil, false, fmt.Errorf("database is nil")
	}
	where := " WHERE 1=1"
	args := []interface{}{}
	if f.Before != 0 {
		where += " AND id < ?"
		args = append(args, f.Before)
	}
	if f.From != "" {
		where += " AND substr(created_at, 1, 10) >= ?"
		args = append(args, f.From)
	}
	if f.To != "" {
		where += " AND substr(created_at, 1, 10) <= ?"
		args = append(args, f.To)
	}
	if f.ProjectID != "" {
		where += " AND project_id = ?"
		args = append(args, f.ProjectID)
	}
	if f.Kind != "" {
		where += " AND kind = ?"
		args = append(args, f.Kind)
	}
	if f.Model != "" {
		where += " AND model = ?"
		args = append(args, f.Model)
	}
	if f.Actor != "" {
		where += " AND actor = ?"
		args = append(args, f.Actor)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = tokenmeter.DefaultPageSize
	}
	args = append(args, limit+1)
	rows, err := s.db.Query(`
SELECT id, created_at, project_id, kind, actor, run_id, title, model,
	prompt_tokens, cached_tokens, cache_write_tokens, completion_tokens, reasoning_tokens, total_tokens, estimated
FROM usage_entries`+where+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, false, fmt.Errorf("查询台账明细失败: %w", err)
	}
	defer rows.Close()
	out := []tokenmeter.StoredEntry{}
	for rows.Next() {
		var e tokenmeter.StoredEntry
		var kind string
		var estimated int
		if err := rows.Scan(&e.ID, &e.CreatedAt, &e.ProjectID, &kind, &e.Actor, &e.RunID, &e.Title, &e.Model,
			&e.Usage.PromptTokens, &e.Usage.CachedTokens, &e.Usage.CacheWriteTokens,
			&e.Usage.CompletionTokens, &e.Usage.ReasoningTokens, &e.Usage.TotalTokens, &estimated); err != nil {
			return nil, false, fmt.Errorf("扫描台账明细失败: %w", err)
		}
		e.Kind = tokenmeter.Kind(kind)
		e.Usage.Estimated = estimated != 0
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("遍历台账明细失败: %w", err)
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// EntryByID 按 id 精确取一条明细。
func (s *TokenMeterStore) EntryByID(id int64) (tokenmeter.StoredEntry, bool, error) {
	if s.db == nil {
		return tokenmeter.StoredEntry{}, false, fmt.Errorf("database is nil")
	}
	var e tokenmeter.StoredEntry
	var kind string
	var estimated int
	err := s.db.QueryRow(`
SELECT id, created_at, project_id, kind, actor, run_id, title, model,
	prompt_tokens, cached_tokens, cache_write_tokens, completion_tokens, reasoning_tokens, total_tokens, estimated
FROM usage_entries WHERE id = ?`, id).Scan(&e.ID, &e.CreatedAt, &e.ProjectID, &kind, &e.Actor, &e.RunID, &e.Title, &e.Model,
		&e.Usage.PromptTokens, &e.Usage.CachedTokens, &e.Usage.CacheWriteTokens,
		&e.Usage.CompletionTokens, &e.Usage.ReasoningTokens, &e.Usage.TotalTokens, &estimated)
	if err == sql.ErrNoRows {
		return tokenmeter.StoredEntry{}, false, nil
	}
	if err != nil {
		return tokenmeter.StoredEntry{}, false, fmt.Errorf("查询台账明细失败: %w", err)
	}
	e.Kind = tokenmeter.Kind(kind)
	e.Usage.Estimated = estimated != 0
	return e, true, nil
}

// Retention 返回当前保留条数与最旧一条的 created_at。
func (s *TokenMeterStore) Retention() (int, string, error) {
	if s.db == nil {
		return 0, "", fmt.Errorf("database is nil")
	}
	var count int
	var oldest sql.NullString
	if err := s.db.QueryRow(`SELECT COUNT(*), MIN(created_at) FROM usage_entries`).Scan(&count, &oldest); err != nil {
		return 0, "", fmt.Errorf("查询保留信息失败: %w", err)
	}
	if !oldest.Valid {
		return count, "", nil
	}
	return count, oldest.String, nil
}

// LoadPrices 读价格表原文；从未设置过时返回 !ok。
func (s *TokenMeterStore) LoadPrices() ([]byte, bool, error) {
	if s.db == nil {
		return nil, false, fmt.Errorf("database is nil")
	}
	var raw []byte
	err := s.db.QueryRow(`SELECT doc FROM model_prices WHERE id = 1`).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("读取价格表失败: %w", err)
	}
	return raw, true, nil
}

// SavePrices 整体替换价格表原文。
func (s *TokenMeterStore) SavePrices(raw []byte) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	if _, err := s.db.Exec(`
INSERT INTO model_prices (id, doc, updated_at) VALUES (1, ?, datetime('now', 'localtime'))
ON CONFLICT(id) DO UPDATE SET doc = excluded.doc, updated_at = excluded.updated_at`, raw); err != nil {
		return fmt.Errorf("保存价格表失败: %w", err)
	}
	return nil
}

// LoadLegacy 读历史未归属合计；没有记录时返回 !ok。
func (s *TokenMeterStore) LoadLegacy() (tokenmeter.Legacy, bool, error) {
	if s.db == nil {
		return tokenmeter.Legacy{}, false, fmt.Errorf("database is nil")
	}
	var raw []byte
	err := s.db.QueryRow(`SELECT doc FROM usage_meta WHERE key = 'legacy'`).Scan(&raw)
	if err == sql.ErrNoRows {
		return tokenmeter.Legacy{}, false, nil
	}
	if err != nil {
		return tokenmeter.Legacy{}, false, fmt.Errorf("读取历史未归属合计失败: %w", err)
	}
	var l tokenmeter.Legacy
	if err := json.Unmarshal(raw, &l); err != nil {
		return tokenmeter.Legacy{}, false, fmt.Errorf("解码历史未归属合计失败: %w", err)
	}
	return l, true, nil
}

// SaveLegacy 落盘历史未归属合计。
func (s *TokenMeterStore) SaveLegacy(l tokenmeter.Legacy) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(`
INSERT INTO usage_meta (key, doc) VALUES ('legacy', ?)
ON CONFLICT(key) DO UPDATE SET doc = excluded.doc`, raw); err != nil {
		return fmt.Errorf("保存历史未归属合计失败: %w", err)
	}
	return nil
}

// LegacySource 列出升级前台账（model_token_usage 旧表）的旧记录。
// 表已无写入方（旧路径已拆），这里只读。
func (s *TokenMeterStore) LegacySource() ([]tokenmeter.LegacyRow, error) {
	if s.db == nil {
		return nil, fmt.Errorf("database is nil")
	}
	rows, err := s.db.Query(`
SELECT id, COALESCE(model_calls, 0), COALESCE(prompt_tokens, 0),
	COALESCE(completion_tokens, 0), COALESCE(total_tokens, 0)
FROM model_token_usage ORDER BY rowid ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取旧台账失败: %w", err)
	}
	defer rows.Close()
	out := []tokenmeter.LegacyRow{}
	for rows.Next() {
		var r tokenmeter.LegacyRow
		if err := rows.Scan(&r.ID, &r.Calls, &r.PromptTokens, &r.CompletionTokens, &r.TotalTokens); err != nil {
			return nil, fmt.Errorf("扫描旧台账失败: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteLegacySourceRow 删除一条旧记录。
func (s *TokenMeterStore) DeleteLegacySourceRow(id string) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	if _, err := s.db.Exec(`DELETE FROM model_token_usage WHERE id = ?`, id); err != nil {
		return fmt.Errorf("删除旧台账记录失败: %w", err)
	}
	return nil
}
