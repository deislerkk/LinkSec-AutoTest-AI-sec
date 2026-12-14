package tokenmeter

import (
	"fmt"
	"sort"
	"sync"
)

// memStore 是 Store 的内存实现：模块测试专用，生产走 SQLite
// （internal/database/tokenmeter_store.go）。行为语义与生产实现一致——
// 一次 RecordUsage 原子完成「写明细 + 累加汇总 + 淘汰超限最旧」。

type memStore struct {
	mu         sync.Mutex
	maxEntries int
	nextID     int64
	entries    []StoredEntry // 按 id 升序（即时间序）
	rollups    map[string]*RollupRow
	prices     []byte
	hasPrices  bool
	legacy     Legacy
	hasLegacy  bool
	legacySrc  []LegacyRow
}

func newMemStore(maxEntries int) *memStore {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	return &memStore{maxEntries: maxEntries, rollups: map[string]*RollupRow{}}
}

func rollupKeyOf(r RollupRow) string {
	side := "measured"
	if r.Estimated {
		side = "estimated"
	}
	return r.Day + "/" + r.ProjectID + "/" + string(r.Kind) + "/" + r.Model + "/" + side
}

func (m *memStore) RecordUsage(e StoredEntry) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	e.ID = m.nextID
	m.entries = append(m.entries, e)
	if n := len(m.entries); n > m.maxEntries {
		m.entries = m.entries[n-m.maxEntries:]
	}
	day := e.CreatedAt
	if len(day) >= 10 {
		day = day[:10]
	}
	key := rollupKeyOf(RollupRow{Day: day, ProjectID: e.ProjectID, Kind: e.Kind, Model: e.Model, Estimated: e.Usage.Estimated})
	row, ok := m.rollups[key]
	if !ok {
		row = &RollupRow{Day: day, ProjectID: e.ProjectID, Kind: e.Kind, Model: e.Model, Estimated: e.Usage.Estimated}
		m.rollups[key] = row
	}
	row.Calls++
	row.PromptTokens += e.Usage.PromptTokens
	row.CachedTokens += e.Usage.CachedTokens
	row.CacheWriteTokens += e.Usage.CacheWriteTokens
	row.CompletionTokens += e.Usage.CompletionTokens
	row.ReasoningTokens += e.Usage.ReasoningTokens
	row.TotalTokens += e.Usage.TotalTokens
	row.UpdatedAt = e.CreatedAt
	return e.ID, nil
}

func (m *memStore) Rollups(from, to, projectID string) ([]RollupRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []RollupRow{}
	for _, r := range m.rollups {
		if from != "" && r.Day < from {
			continue
		}
		if to != "" && r.Day > to {
			continue
		}
		if projectID != "" && r.ProjectID != projectID {
			continue
		}
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		return rollupKeyOf(out[i]) < rollupKeyOf(out[j])
	})
	return out, nil
}

func (m *memStore) QueryEntries(f EntryFilter) ([]StoredEntry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	matched := make([]StoredEntry, 0, len(m.entries))
	for i := len(m.entries) - 1; i >= 0; i-- { // 从新到旧
		e := m.entries[i]
		if f.Before != 0 && e.ID >= f.Before {
			continue
		}
		if f.From != "" && e.CreatedAt[:10] < f.From {
			continue
		}
		if f.To != "" && e.CreatedAt[:10] > f.To {
			continue
		}
		if f.ProjectID != "" && e.ProjectID != f.ProjectID {
			continue
		}
		if f.Kind != "" && string(e.Kind) != f.Kind {
			continue
		}
		if f.Model != "" && e.Model != f.Model {
			continue
		}
		if f.Actor != "" && e.Actor != f.Actor {
			continue
		}
		matched = append(matched, e)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if len(matched) > limit {
		return matched[:limit], true, nil
	}
	return matched, false, nil
}

func (m *memStore) EntryByID(id int64) (StoredEntry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.entries {
		if e.ID == id {
			return e, true, nil
		}
	}
	return StoredEntry{}, false, nil
}

func (m *memStore) Retention() (int, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) == 0 {
		return 0, "", nil
	}
	return len(m.entries), m.entries[0].CreatedAt, nil
}

func (m *memStore) LoadPrices() ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasPrices {
		return nil, false, nil
	}
	return append([]byte(nil), m.prices...), true, nil
}

func (m *memStore) SavePrices(raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prices = append([]byte(nil), raw...)
	m.hasPrices = true
	return nil
}

func (m *memStore) LoadLegacy() (Legacy, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.legacy, m.hasLegacy, nil
}

func (m *memStore) SaveLegacy(l Legacy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.legacy, m.hasLegacy = l, true
	return nil
}

func (m *memStore) LegacySource() ([]LegacyRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]LegacyRow(nil), m.legacySrc...), nil
}

func (m *memStore) DeleteLegacySourceRow(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, r := range m.legacySrc {
		if r.ID == id {
			m.legacySrc = append(m.legacySrc[:i], m.legacySrc[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("旧记录 %s 不存在", id)
}

// seedLegacySource 预置升级前旧记录（迁移测试用）。
func (m *memStore) seedLegacySource(rows []LegacyRow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.legacySrc = append(m.legacySrc, rows...)
}
