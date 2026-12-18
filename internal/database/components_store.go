package database

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"linksec-ai/internal/componentsinv"
)

// ComponentsStore 是 componentsinv.Store 的 SQLite 生产适配器。
type ComponentsStore struct {
	db  *DB
	seq int
}

// NewComponentsStore 构造组件台账 SQLite 存储。
func NewComponentsStore(db *DB) *ComponentsStore {
	return &ComponentsStore{db: db}
}

func (s *ComponentsStore) newID() string {
	s.seq++
	return fmt.Sprintf("cmp-%d-%04x", time.Now().UnixMilli(), s.seq&0xffff)
}

// UpsertComponent 实现 componentsinv.Store：dedup (project_id,host,port,name) upsert，
// 命中仅更新 version/updated_at（vuln_ids/source/created_at 保留，契约 §5）。
func (s *ComponentsStore) UpsertComponent(projectID string, f componentsinv.Fingerprint) (componentsinv.Component, error) {
	if s.db == nil {
		return componentsinv.Component{}, fmt.Errorf("database is nil")
	}
	host := componentsinv.ClampText(f.Host)
	name := componentsinv.ClampText(f.Name)
	version := componentsinv.ClampText(f.Version)
	proto := f.Proto
	if proto != componentsinv.ProtoUDP {
		proto = componentsinv.ProtoTCP
	}
	vulnIDs := f.VulnIDs
	if vulnIDs == nil {
		vulnIDs = []string{}
	}
	vulnJSON, err := json.Marshal(vulnIDs)
	if err != nil {
		return componentsinv.Component{}, err
	}
	now := time.Now().Format(componentsinv.TimeLayout)
	if _, err := s.db.Exec(`
		INSERT INTO components (id, project_id, host, port, proto, name, version, vuln_ids, source, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(project_id, host, port, name) DO UPDATE SET
			version = excluded.version,
			updated_at = excluded.updated_at`,
		s.newID(), projectID, host, f.Port, proto, name, version, string(vulnJSON), componentsinv.SourceScan, now, now); err != nil {
		return componentsinv.Component{}, err
	}
	return s.getByDedup(projectID, host, f.Port, name)
}

func (s *ComponentsStore) getByDedup(projectID, host string, port int, name string) (componentsinv.Component, error) {
	row := s.db.QueryRow(`
		SELECT id, project_id, host, port, proto, name, version, vuln_ids, source, created_at, updated_at
		FROM components WHERE project_id = ? AND host = ? AND port = ? AND name = ?`,
		projectID, host, port, name)
	return scanComponent(row)
}

// ListComponents 实现 componentsinv.Store：按项目（可选 host 过滤）返回稳定排序分页结果。
func (s *ComponentsStore) ListComponents(projectID, host string, limit, offset int) ([]componentsinv.Component, int, error) {
	if s.db == nil {
		return nil, 0, fmt.Errorf("database is nil")
	}
	where := " WHERE project_id = ?"
	args := []interface{}{projectID}
	if host != "" {
		where += " AND host = ?"
		args = append(args, host)
	}
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM components"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]interface{}(nil), args...), limit, offset)
	rows, err := s.db.Query(`
		SELECT id, project_id, host, port, proto, name, version, vuln_ids, source, created_at, updated_at
		FROM components`+where+` ORDER BY host ASC, name ASC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	comps, err := scanComponents(rows)
	return comps, total, err
}

// Stats 实现 componentsinv.Store：项目内组件聚合统计。
func (s *ComponentsStore) Stats(projectID string) (componentsinv.ComponentsStats, error) {
	st := componentsinv.ComponentsStats{ByHost: map[string]int{}}
	if s.db == nil {
		return st, fmt.Errorf("database is nil")
	}
	var total, withVulns int
	if err := s.db.QueryRow(`
		SELECT COUNT(*), COUNT(CASE WHEN vuln_ids != '[]' THEN 1 END)
		FROM components WHERE project_id = ?`, projectID).Scan(&total, &withVulns); err != nil {
		return st, err
	}
	st.Total = total
	st.WithVulns = withVulns
	rows, err := s.db.Query(`SELECT host, COUNT(*) FROM components WHERE project_id = ? GROUP BY host`, projectID)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		var n int
		if err := rows.Scan(&h, &n); err != nil {
			return st, err
		}
		st.ByHost[componentsinv.ClampText(h)] = n
	}
	return st, rows.Err()
}

// rowScanner 抽象 *sql.Row 与 *sql.Rows 的 Scan。
type rowScanner interface {
	Scan(dest ...interface{}) error
}

func scanComponent(sc rowScanner) (componentsinv.Component, error) {
	var c componentsinv.Component
	var vulnRaw string
	if err := sc.Scan(&c.ID, &c.ProjectID, &c.Host, &c.Port, &c.Proto, &c.Name, &c.Version, &vulnRaw, &c.Source, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return componentsinv.Component{}, err
	}
	_ = json.Unmarshal([]byte(vulnRaw), &c.VulnIDs)
	if c.VulnIDs == nil {
		c.VulnIDs = []string{}
	}
	return c, nil
}

func scanComponents(rows *sql.Rows) ([]componentsinv.Component, error) {
	out := []componentsinv.Component{}
	for rows.Next() {
		c, err := scanComponent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
