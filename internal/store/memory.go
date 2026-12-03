package store

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
)

// Memory is an in-process Store.
type Memory struct {
	mu       sync.Mutex
	repos    map[string]*Repo
	policies map[string][]PolicyVersion
	items    map[string]map[string]*Item
	jobs     []*Job
	nextJob  int64
	records  map[string]memRecord
	usage    map[string]Usage
}

type memRecord struct {
	repo string
	doc  []byte
	at   time.Time
}

// NewMemory returns an empty in-process store.
func NewMemory() *Memory {
	return &Memory{repos: map[string]*Repo{}, policies: map[string][]PolicyVersion{}, items: map[string]map[string]*Item{},
		records: map[string]memRecord{}, usage: map[string]Usage{}}
}

func (m *Memory) Close() error { return nil }

func (m *Memory) UpsertRepo(_ context.Context, r *Repo) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *r
	m.repos[r.FullName] = &c
	return nil
}

func (m *Memory) GetRepo(_ context.Context, name string) (*Repo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.repos[name]
	if !ok {
		return nil, ErrNotFound
	}
	c := *r
	return &c, nil
}

func (m *Memory) ListRepos(context.Context) ([]*Repo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Repo
	for _, r := range m.repos {
		c := *r
		out = append(out, &c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FullName < out[j].FullName })
	return out, nil
}

func (m *Memory) DeleteRepo(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.repos, name)
	delete(m.policies, name)
	delete(m.items, name)
	var kept []*Job
	for _, j := range m.jobs {
		if j.Repo != name {
			kept = append(kept, j)
		}
	}
	m.jobs = kept
	return nil
}

func (m *Memory) SavePolicy(_ context.Context, repo, yaml, author string, at time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.repos[repo]
	if !ok {
		return 0, ErrNotFound
	}
	v := len(m.policies[repo]) + 1
	m.policies[repo] = append(m.policies[repo], PolicyVersion{Version: v, YAML: yaml, Author: author, At: at.UTC()})
	r.PolicyYAML = yaml
	return v, nil
}

func (m *Memory) PolicyHistory(_ context.Context, repo string) ([]PolicyVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := append([]PolicyVersion{}, m.policies[repo]...)
	sort.Slice(h, func(i, j int) bool { return h[i].Version > h[j].Version })
	return h, nil
}

func (m *Memory) SaveFindings(_ context.Context, repo string, fs []finding.Finding, files []string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.items[repo]
	next := map[string]*Item{}
	for id, it := range old {
		if len(files) > 0 && !inFiles(it.Finding.Endpoint.File, files) {
			next[id] = it
		}
	}
	for _, f := range fs {
		it := &Item{Repo: repo, Finding: f, Updated: at.UTC()}
		if prev, ok := old[f.Endpoint.ID]; ok {
			it.PR, it.PRURL, it.PRState, it.Issue, it.RecordID = prev.PR, prev.PRURL, prev.PRState, prev.Issue, prev.RecordID
		}
		next[f.Endpoint.ID] = it
	}
	m.items[repo] = next
	return nil
}

func (m *Memory) Findings(_ context.Context, repo string) ([]Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Item{}
	for _, it := range m.items[repo] {
		out = append(out, *it)
	}
	sortItems(out)
	return out, nil
}

func sortItems(out []Item) {
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Finding.Endpoint, out[j].Finding.Endpoint
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.ID < b.ID
	})
}

func (m *Memory) UpdateItem(_ context.Context, repo, id string, fn func(*Item)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.items[repo][id]
	if !ok {
		return ErrNotFound
	}
	fn(it)
	return nil
}

func copyJob(j *Job) *Job {
	c := *j
	c.Transitions = append([]Transition{}, j.Transitions...)
	return &c
}

func (m *Memory) Enqueue(_ context.Context, j *Job) (*Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.jobs {
		if e.Repo == j.Repo && e.Kind == j.Kind && e.Key == j.Key && !e.Done() {
			return copyJob(e), nil
		}
	}
	m.nextJob++
	n := copyJob(j)
	n.ID, n.State = m.nextJob, Queued
	if n.Created.IsZero() {
		n.Created = time.Now().UTC()
	}
	n.Updated = n.Created
	n.Transitions = []Transition{{State: Queued, At: n.Created}}
	m.jobs = append(m.jobs, n)
	return copyJob(n), nil
}

func (m *Memory) Claim(_ context.Context, worker string, perRepo int, now time.Time) (*Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	running := map[string]int{}
	for _, j := range m.jobs {
		if j.State != Queued && !j.Done() {
			running[j.Repo]++
		}
	}
	for _, j := range m.jobs {
		if j.State != Queued || j.RunAfter.After(now) || (perRepo > 0 && running[j.Repo] >= perRepo) {
			continue
		}
		j.State, j.Worker, j.Updated = firstWorkingState(j.Kind), worker, now.UTC()
		j.Attempts++
		j.Transitions = append(j.Transitions, Transition{State: j.State, At: now.UTC()})
		return copyJob(j), nil
	}
	return nil, ErrNotFound
}

func (m *Memory) find(id int64) *Job {
	for _, j := range m.jobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

func (m *Memory) Transition(_ context.Context, id int64, state, note string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.find(id)
	if j == nil {
		return ErrNotFound
	}
	j.State, j.Updated = state, at.UTC()
	if state == Failed || state == Blocked {
		j.Error = note
	}
	j.Transitions = append(j.Transitions, Transition{State: state, At: at.UTC(), Note: note})
	return nil
}

func (m *Memory) Retry(_ context.Context, id int64, errText string, runAfter time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.find(id)
	if j == nil {
		return ErrNotFound
	}
	j.State, j.Error, j.RunAfter, j.Worker = Queued, errText, runAfter.UTC(), ""
	j.Transitions = append(j.Transitions, Transition{State: Queued, At: time.Now().UTC(), Note: "retry: " + errText})
	return nil
}

func (m *Memory) GetJob(_ context.Context, id int64) (*Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if j := m.find(id); j != nil {
		return copyJob(j), nil
	}
	return nil, ErrNotFound
}

func (m *Memory) Jobs(_ context.Context, repo string, limit int) ([]*Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Job
	for i := len(m.jobs) - 1; i >= 0 && (limit <= 0 || len(out) < limit); i-- {
		if repo == "" || m.jobs[i].Repo == repo {
			out = append(out, copyJob(m.jobs[i]))
		}
	}
	return out, nil
}

func (m *Memory) PutRecord(_ context.Context, repo, id string, doc []byte, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[id]; ok {
		return nil // records are immutable
	}
	m.records[id] = memRecord{repo, append([]byte{}, doc...), at}
	return nil
}

func (m *Memory) GetRecord(_ context.Context, id string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[id]
	if !ok {
		return nil, ErrNotFound
	}
	return r.doc, nil
}

func (m *Memory) Records(_ context.Context, repo string) ([][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var rs []memRecord
	for _, r := range m.records {
		if r.repo == repo {
			rs = append(rs, r)
		}
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].at.After(rs[j].at) })
	out := [][]byte{}
	for _, r := range rs {
		out = append(out, r.doc)
	}
	return out, nil
}

func (m *Memory) AddUsage(_ context.Context, repo, month string, u Usage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.usage[repo+"\x00"+month]
	c.SandboxSeconds += u.SandboxSeconds
	c.ModelIn += u.ModelIn
	c.ModelOut += u.ModelOut
	c.Fixes += u.Fixes
	c.Scans += u.Scans
	m.usage[repo+"\x00"+month] = c
	return nil
}

func (m *Memory) GetUsage(_ context.Context, repo, month string) (Usage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.usage[repo+"\x00"+month], nil
}
