package codeaudit

import (
	"sort"
	"sync"
)

// MemStore 是 Store 的内存实现：本机无 CGO 时单测使用，语义与 SQLite 实现对齐。
type MemStore struct {
	mu       sync.RWMutex
	plans    map[string]StoredPlan
	jobs     map[string]AuditJob
	findings map[string]AuditFinding
	uploads  map[string]UploadMeta
}

// NewMemStore 创建内存 Store。
func NewMemStore() *MemStore {
	return &MemStore{
		plans:    map[string]StoredPlan{},
		jobs:     map[string]AuditJob{},
		findings: map[string]AuditFinding{},
		uploads:  map[string]UploadMeta{},
	}
}

func cloneJob(j AuditJob) AuditJob {
	j.Logs = append([]string(nil), j.Logs...)
	j.Plan.Steps = append([]AuditStep(nil), j.Plan.Steps...)
	j.Plan.Tools = append([]string(nil), j.Plan.Tools...)
	return j
}

func (m *MemStore) SavePlan(p StoredPlan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.plans[p.ID] = p
	return nil
}

func (m *MemStore) GetPlan(id string) (StoredPlan, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.plans[id]
	if !ok {
		return StoredPlan{}, ErrPlanNotFound
	}
	return p, nil
}

func (m *MemStore) CreateJob(j AuditJob) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jobs[j.ID] = cloneJob(j)
	return nil
}

func (m *MemStore) UpdateJob(j AuditJob) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.jobs[j.ID]; !ok {
		return ErrJobNotFound
	}
	m.jobs[j.ID] = cloneJob(j)
	return nil
}

func (m *MemStore) GetJob(id string) (AuditJob, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	if !ok {
		return AuditJob{}, ErrJobNotFound
	}
	return cloneJob(j), nil
}

func (m *MemStore) ListJobs(f JobFilter) ([]AuditJob, int, error) {
	m.mu.RLock()
	var all []AuditJob
	for _, j := range m.jobs {
		if f.ProjectID != "" && j.ProjectID != f.ProjectID {
			continue
		}
		if f.CreatedBy != "" && j.CreatedBy != f.CreatedBy {
			continue
		}
		if f.Status != "" && j.Status != f.Status {
			continue
		}
		all = append(all, cloneJob(j))
	}
	m.mu.RUnlock()
	sort.Slice(all, func(a, b int) bool {
		if all[a].CreatedAt != all[b].CreatedAt {
			return all[a].CreatedAt > all[b].CreatedAt
		}
		return all[a].ID > all[b].ID
	})
	total := len(all)
	off := f.Offset
	if off < 0 {
		off = 0
	}
	if off > total {
		off = total
	}
	end := total
	if f.Limit > 0 && off+f.Limit < end {
		end = off + f.Limit
	}
	return all[off:end], total, nil
}

func (m *MemStore) ListActiveJobs() ([]AuditJob, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []AuditJob
	for _, j := range m.jobs {
		if IsActiveStatus(j.Status) {
			out = append(out, cloneJob(j))
		}
	}
	return out, nil
}

func (m *MemStore) InsertFindings(fs []AuditFinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range fs {
		m.findings[f.ID] = f
	}
	return nil
}

func (m *MemStore) ListFindings(jobID string) ([]AuditFinding, error) {
	m.mu.RLock()
	var out []AuditFinding
	for _, f := range m.findings {
		if f.JobID == jobID {
			out = append(out, f)
		}
	}
	m.mu.RUnlock()
	SortFindings(out)
	return out, nil
}

func (m *MemStore) GetFinding(id string) (AuditFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	f, ok := m.findings[id]
	if !ok {
		return AuditFinding{}, ErrFindingNotFound
	}
	return f, nil
}

func (m *MemStore) UpdateFinding(f AuditFinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.findings[f.ID]; !ok {
		return ErrFindingNotFound
	}
	m.findings[f.ID] = f
	return nil
}

func (m *MemStore) SaveUpload(u UploadMeta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.uploads[u.UploadID] = u
	return nil
}

func (m *MemStore) GetUpload(id string) (UploadMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.uploads[id]
	if !ok {
		return UploadMeta{}, ErrUploadNotFound
	}
	return u, nil
}

func (m *MemStore) ListUploads(projectID string) ([]UploadMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []UploadMeta
	for _, u := range m.uploads {
		if projectID == "" || u.ProjectID == projectID {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].UploadID < out[b].UploadID })
	return out, nil
}

func (m *MemStore) DeleteUpload(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.uploads, id)
	return nil
}

// SortFindings 按严重度降序、文件、起始行、ID 稳定排序（契约 §3.4）。
func SortFindings(fs []AuditFinding) {
	sort.SliceStable(fs, func(a, b int) bool {
		ra, rb := SeverityRank(fs[a].Severity), SeverityRank(fs[b].Severity)
		if ra != rb {
			return ra > rb
		}
		if fs[a].File != fs[b].File {
			return fs[a].File < fs[b].File
		}
		if fs[a].LineStart != fs[b].LineStart {
			return fs[a].LineStart < fs[b].LineStart
		}
		return fs[a].ID < fs[b].ID
	})
}
