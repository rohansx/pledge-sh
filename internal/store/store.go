// Package store keeps repositories, findings, jobs, records, policy versions
// and usage. Memory backs tests and single-process use; Postgres backs the
// hosted and self-hosted services. Both pass the same test suite.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("store: not found")

// Repo is an installed repository.
type Repo struct {
	FullName string `json:"full_name"` // owner/name
	// Forge names the host: "gitlab", "bitbucket", or "github". Empty means
	// GitHub, which is what every repository saved before other hosts existed
	// carries.
	Forge          string `json:"forge,omitempty"`
	InstallationID int64  `json:"installation_id"`
	DefaultBranch  string `json:"default_branch"`
	Head           string `json:"head,omitempty"` // last scanned commit
	Plan           string `json:"plan,omitempty"`
	AutoFix        bool   `json:"auto_fix"` // open pull requests without being asked
	// PolicyYAML overrides the repository's own policy file when set in the
	// web editor; empty means "use .pledge/policy.yaml or the default".
	PolicyYAML string    `json:"policy_yaml,omitempty"`
	ScannedAt  time.Time `json:"scanned_at"`
}

// PolicyVersion is one saved policy.
type PolicyVersion struct {
	Version int       `json:"version"`
	YAML    string    `json:"yaml"`
	Author  string    `json:"author"`
	At      time.Time `json:"at"`
}

// Item is a finding plus what Pledge has done about it.
type Item struct {
	Repo     string          `json:"repo"`
	Finding  finding.Finding `json:"finding"`
	PR       int             `json:"pr,omitempty"`
	PRURL    string          `json:"pr_url,omitempty"`
	PRState  string          `json:"pr_state,omitempty"` // open | merged | closed
	Issue    int             `json:"issue,omitempty"`
	RecordID string          `json:"record_id,omitempty"`
	Updated  time.Time       `json:"updated"`
}

// Job states, in order.
const (
	Queued    = "queued"
	Detecting = "detecting"
	Fixing    = "fixing"
	Building  = "building"
	Verifying = "verifying"
	Published = "published"
	Blocked   = "blocked"
	Failed    = "failed"
)

// Job kinds.
const (
	KindScan = "scan"
	KindFix  = "fix"
	KindPR   = "pr_check"
)

// Transition is one state change.
type Transition struct {
	State string    `json:"state"`
	At    time.Time `json:"at"`
	Note  string    `json:"note,omitempty"`
}

// Job is one unit of work.
type Job struct {
	ID          int64           `json:"id"`
	Repo        string          `json:"repo"`
	Kind        string          `json:"kind"`
	Key         string          `json:"key"` // endpoint id, PR number or commit; dedupes active jobs
	Payload     json.RawMessage `json:"payload,omitempty"`
	State       string          `json:"state"`
	Attempts    int             `json:"attempts"`
	Error       string          `json:"error,omitempty"`
	Worker      string          `json:"worker,omitempty"`
	RunAfter    time.Time       `json:"run_after"`
	Created     time.Time       `json:"created"`
	Updated     time.Time       `json:"updated"`
	Transitions []Transition    `json:"transitions"`
}

// Done reports whether the job has finished.
func (j *Job) Done() bool { return j.State == Published || j.State == Blocked || j.State == Failed }

// Usage is what one repository consumed in one month.
type Usage struct {
	SandboxSeconds int `json:"sandbox_seconds"`
	ModelIn        int `json:"model_input_tokens"`
	ModelOut       int `json:"model_output_tokens"`
	Fixes          int `json:"fixes"`
	Scans          int `json:"scans"`
}

// Store is the persistence interface.
type Store interface {
	UpsertRepo(ctx context.Context, r *Repo) error
	GetRepo(ctx context.Context, fullName string) (*Repo, error)
	ListRepos(ctx context.Context) ([]*Repo, error)
	// DeleteRepo removes a repository and everything stored for it except
	// records, which are evidence and are kept.
	DeleteRepo(ctx context.Context, fullName string) error

	// SavePolicy stores a new version and makes it current.
	SavePolicy(ctx context.Context, repo, yaml, author string, at time.Time) (int, error)
	PolicyHistory(ctx context.Context, repo string) ([]PolicyVersion, error)

	// SaveFindings replaces a repository's findings. With files set, only
	// findings located in those files are replaced. Pull request, issue and
	// record links survive for endpoints that are still present.
	SaveFindings(ctx context.Context, repo string, fs []finding.Finding, files []string, at time.Time) error
	Findings(ctx context.Context, repo string) ([]Item, error)
	// UpdateItem changes the links on one finding.
	UpdateItem(ctx context.Context, repo, endpointID string, fn func(*Item)) error

	// Enqueue adds a job, or returns the active job with the same repo, kind
	// and key.
	Enqueue(ctx context.Context, j *Job) (*Job, error)
	// Claim takes the oldest runnable job whose repository has fewer than
	// perRepo jobs running, and moves it to its first working state.
	Claim(ctx context.Context, worker string, perRepo int, now time.Time) (*Job, error)
	Transition(ctx context.Context, id int64, state, note string, at time.Time) error
	// Retry puts a claimed job back in the queue to run after a delay.
	Retry(ctx context.Context, id int64, errText string, runAfter time.Time) error
	GetJob(ctx context.Context, id int64) (*Job, error)
	Jobs(ctx context.Context, repo string, limit int) ([]*Job, error)

	PutRecord(ctx context.Context, repo, id string, doc []byte, at time.Time) error
	GetRecord(ctx context.Context, id string) ([]byte, error)
	Records(ctx context.Context, repo string) ([][]byte, error)

	AddUsage(ctx context.Context, repo, month string, u Usage) error
	GetUsage(ctx context.Context, repo, month string) (Usage, error)

	Close() error
}

func firstWorkingState(kind string) string {
	if kind == KindFix {
		return Fixing
	}
	return Detecting
}

func inFiles(file string, files []string) bool {
	for _, f := range files {
		if f == file {
			return true
		}
	}
	return false
}
