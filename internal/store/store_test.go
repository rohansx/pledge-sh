package store

import (
	"context"
	"errors"
	"github.com/pledge-dev/pledge/internal/selftls"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
)

var t0 = time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)

func f(id, file string, code finding.Code) finding.Finding {
	return finding.Finding{Code: code, Status: finding.StatusFixable, Endpoint: finding.Endpoint{ID: id, Stack: "nginx", File: file, Line: 1}}
}

// suite is the contract both stores meet.
func suite(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.GetRepo(ctx, "a/b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing repo: %v", err)
	}
	if err := s.UpsertRepo(ctx, &Repo{FullName: "a/b", InstallationID: 7, DefaultBranch: "main"}); err != nil {
		t.Fatal(err)
	}
	s.UpsertRepo(ctx, &Repo{FullName: "a/c", InstallationID: 7, DefaultBranch: "main"})
	s.UpsertRepo(ctx, &Repo{FullName: "a/b", InstallationID: 7, DefaultBranch: "trunk", AutoFix: true, Head: "abc"})
	r, err := s.GetRepo(ctx, "a/b")
	if err != nil || r.DefaultBranch != "trunk" || !r.AutoFix || r.Head != "abc" {
		t.Fatalf("%+v %v", r, err)
	}
	if rs, _ := s.ListRepos(ctx); len(rs) != 2 || rs[0].FullName != "a/b" {
		t.Fatalf("%+v", rs)
	}

	// A repository remembers which forge it lives on. One saved without a
	// forge (every row written before other forges existed) reads back empty,
	// which means GitHub.
	if r.Forge != "" {
		t.Fatalf("forge of a repository saved without one: %q", r.Forge)
	}
	if err := s.UpsertRepo(ctx, &Repo{FullName: "grp/sub/proj", Forge: "gitlab", DefaultBranch: "main"}); err != nil {
		t.Fatal(err)
	}
	if g, err := s.GetRepo(ctx, "grp/sub/proj"); err != nil || g.Forge != "gitlab" {
		t.Fatalf("%+v %v", g, err)
	}
	if rs, _ := s.ListRepos(ctx); len(rs) != 3 || rs[2].Forge != "gitlab" || rs[0].Forge != "" {
		t.Fatalf("%+v", rs)
	}
	if err := s.DeleteRepo(ctx, "grp/sub/proj"); err != nil {
		t.Fatal(err)
	}

	t.Run("policy versions", func(t *testing.T) {
		v1, err := s.SavePolicy(ctx, "a/b", "version: 1\n", "ann", t0)
		if err != nil || v1 != 1 {
			t.Fatal(v1, err)
		}
		v2, _ := s.SavePolicy(ctx, "a/b", "version: 1\nprofile: strict\n", "bob", t0.Add(time.Hour))
		h, _ := s.PolicyHistory(ctx, "a/b")
		if v2 != 2 || len(h) != 2 || h[0].Version != 2 || h[0].Author != "bob" || !h[1].At.Equal(t0) {
			t.Fatalf("%+v", h)
		}
		if r, _ := s.GetRepo(ctx, "a/b"); r.PolicyYAML != "version: 1\nprofile: strict\n" {
			t.Fatalf("current policy: %q", r.PolicyYAML)
		}
		if _, err := s.SavePolicy(ctx, "no/such", "x", "a", t0); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	})

	t.Run("findings", func(t *testing.T) {
		s.SaveFindings(ctx, "a/b", []finding.Finding{f("e1", "x.conf", finding.PinnedClassical), f("e2", "y.conf", finding.TLS12Only)}, nil, t0)
		if err := s.UpdateItem(ctx, "a/b", "e1", func(it *Item) { it.PR, it.PRURL, it.PRState, it.RecordID = 12, "u", "open", "plg_1" }); err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateItem(ctx, "a/b", "nope", func(*Item) {}); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		// A rescan of x.conf alone keeps y.conf, and keeps e1's pull request link.
		e1 := f("e1", "x.conf", finding.Ready)
		e1.Status = finding.StatusReady
		s.SaveFindings(ctx, "a/b", []finding.Finding{e1}, []string{"x.conf"}, t0.Add(time.Minute))
		items, _ := s.Findings(ctx, "a/b")
		if len(items) != 2 || items[0].Finding.Code != finding.Ready || items[0].PR != 12 || items[0].RecordID != "plg_1" || items[1].Finding.Endpoint.ID != "e2" {
			t.Fatalf("%+v", items)
		}
		// A full scan drops endpoints that no longer exist.
		s.SaveFindings(ctx, "a/b", []finding.Finding{e1}, nil, t0.Add(2*time.Minute))
		if items, _ = s.Findings(ctx, "a/b"); len(items) != 1 {
			t.Fatalf("%+v", items)
		}
	})

	t.Run("queue", func(t *testing.T) {
		j1, err := s.Enqueue(ctx, &Job{Repo: "a/b", Kind: KindFix, Key: "e1", Payload: []byte(`{"n":1}`), Created: t0})
		if err != nil || j1.State != Queued || j1.ID == 0 {
			t.Fatalf("%+v %v", j1, err)
		}
		dup, _ := s.Enqueue(ctx, &Job{Repo: "a/b", Kind: KindFix, Key: "e1", Created: t0})
		if dup.ID != j1.ID {
			t.Fatal("active job not deduplicated")
		}
		j2, _ := s.Enqueue(ctx, &Job{Repo: "a/b", Kind: KindFix, Key: "e2", Created: t0.Add(time.Second)})
		j3, _ := s.Enqueue(ctx, &Job{Repo: "a/c", Kind: KindScan, Key: "head", Created: t0.Add(2 * time.Second)})

		c1, err := s.Claim(ctx, "w1", 1, t0.Add(time.Minute))
		if err != nil || c1.ID != j1.ID || c1.State != Fixing || c1.Attempts != 1 || string(c1.Payload) != `{"n":1}` {
			t.Fatalf("%+v %v", c1, err)
		}
		// The per-repository limit skips a/b's second job and takes a/c's.
		c2, err := s.Claim(ctx, "w2", 1, t0.Add(time.Minute))
		if err != nil || c2.ID != j3.ID || c2.State != Detecting {
			t.Fatalf("%+v %v", c2, err)
		}
		if _, err := s.Claim(ctx, "w3", 1, t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("limit not enforced: %v", err)
		}
		s.Transition(ctx, j1.ID, Building, "", t0.Add(2*time.Minute))
		s.Transition(ctx, j1.ID, Verifying, "", t0.Add(3*time.Minute))
		s.Transition(ctx, j1.ID, Published, "PR 12", t0.Add(4*time.Minute))
		got, _ := s.GetJob(ctx, j1.ID)
		if !got.Done() || len(got.Transitions) != 5 || got.Transitions[4].Note != "PR 12" || !got.Transitions[2].At.Equal(t0.Add(2*time.Minute)) {
			t.Fatalf("%+v", got)
		}
		// With j1 done, a/b's next job is claimable; a retry delays it.
		c3, err := s.Claim(ctx, "w1", 1, t0.Add(5*time.Minute))
		if err != nil || c3.ID != j2.ID {
			t.Fatalf("%+v %v", c3, err)
		}
		s.Retry(ctx, j2.ID, "docker hub rate limit", t0.Add(10*time.Minute))
		if _, err := s.Claim(ctx, "w1", 1, t0.Add(6*time.Minute)); !errors.Is(err, ErrNotFound) {
			t.Fatal("retried job ran before its delay")
		}
		c4, err := s.Claim(ctx, "w1", 1, t0.Add(11*time.Minute))
		if err != nil || c4.ID != j2.ID || c4.Attempts != 2 || c4.Error != "docker hub rate limit" {
			t.Fatalf("%+v %v", c4, err)
		}
		s.Transition(ctx, j2.ID, Blocked, "library too old", t0.Add(12*time.Minute))
		if got, _ := s.GetJob(ctx, j2.ID); got.Error != "library too old" {
			t.Fatalf("%+v", got)
		}
		// A finished job no longer blocks a new one with the same key.
		again, _ := s.Enqueue(ctx, &Job{Repo: "a/b", Kind: KindFix, Key: "e1", Created: t0.Add(time.Hour)})
		if again.ID == j1.ID {
			t.Fatal("finished job reused")
		}
		js, _ := s.Jobs(ctx, "a/b", 2)
		if len(js) != 2 || js[0].ID != again.ID {
			t.Fatalf("%+v", js)
		}
	})

	t.Run("concurrent claims take distinct jobs", func(t *testing.T) {
		s.UpsertRepo(ctx, &Repo{FullName: "z/z"})
		for i := 0; i < 8; i++ {
			s.Enqueue(ctx, &Job{Repo: "z/z", Kind: KindFix, Key: string(rune('a' + i)), Created: t0})
		}
		var mu sync.Mutex
		seen := map[int64]int{}
		var wg sync.WaitGroup
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if j, err := s.Claim(ctx, "w", 3, t0.Add(48*time.Hour)); err == nil && j.Repo == "z/z" {
					mu.Lock()
					seen[j.ID]++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		for id, n := range seen {
			if n != 1 {
				t.Fatalf("job %d claimed %d times", id, n)
			}
		}
		if len(seen) > 3 {
			t.Fatalf("per-repository limit of 3 exceeded: %d running", len(seen))
		}
	})

	t.Run("records and usage", func(t *testing.T) {
		s.PutRecord(ctx, "a/b", "plg_1", []byte(`{"id":"plg_1"}`), t0)
		s.PutRecord(ctx, "a/b", "plg_2", []byte(`{"id":"plg_2"}`), t0.Add(time.Hour))
		s.PutRecord(ctx, "a/b", "plg_1", []byte(`{"id":"forged"}`), t0)
		if doc, err := s.GetRecord(ctx, "plg_1"); err != nil || string(doc) != `{"id":"plg_1"}` {
			t.Fatalf("records must be immutable: %s %v", doc, err)
		}
		if rs, _ := s.Records(ctx, "a/b"); len(rs) != 2 || string(rs[0]) != `{"id":"plg_2"}` {
			t.Fatalf("%s", rs)
		}
		if _, err := s.GetRecord(ctx, "plg_9"); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		s.AddUsage(ctx, "a/b", "2026-12", Usage{SandboxSeconds: 40, Fixes: 1, ModelIn: 100})
		s.AddUsage(ctx, "a/b", "2026-12", Usage{SandboxSeconds: 2, Scans: 1, ModelOut: 5})
		if u, _ := s.GetUsage(ctx, "a/b", "2026-12"); u != (Usage{SandboxSeconds: 42, Fixes: 1, Scans: 1, ModelIn: 100, ModelOut: 5}) {
			t.Fatalf("%+v", u)
		}
	})

	t.Run("delete keeps records", func(t *testing.T) {
		s.DeleteRepo(ctx, "a/b")
		if _, err := s.GetRepo(ctx, "a/b"); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		if items, _ := s.Findings(ctx, "a/b"); len(items) != 0 {
			t.Fatal("findings kept")
		}
		if js, _ := s.Jobs(ctx, "a/b", 0); len(js) != 0 {
			t.Fatal("jobs kept")
		}
		if _, err := s.GetRecord(ctx, "plg_1"); err != nil {
			t.Fatal("record deleted")
		}
	})
}

func TestMemory(t *testing.T) { suite(t, NewMemory()) }

func TestPostgres(t *testing.T) {
	dsn := os.Getenv("PLEDGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PLEDGE_TEST_DATABASE_URL to run")
	}
	s, err := OpenPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec(`TRUNCATE repos, policy_versions, findings, jobs, records, usage RESTART IDENTITY`); err != nil {
		t.Fatal(err)
	}
	suite(t, s)
}

// A database created before repositories had a forge gains the column on the
// next start, and its rows read back as GitHub's (empty forge).
func TestPostgresAddsForgeToAnOldSchema(t *testing.T) {
	dsn := os.Getenv("PLEDGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PLEDGE_TEST_DATABASE_URL to run")
	}
	ctx := context.Background()
	s, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`TRUNCATE repos, policy_versions, findings, jobs, records, usage RESTART IDENTITY`); err != nil {
		t.Fatal(err)
	}
	// Put the table back the way the previous release left it, with a row.
	if _, err := s.db.Exec(`ALTER TABLE repos DROP COLUMN forge`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO repos (full_name, installation_id, default_branch) VALUES ('old/repo', 9, 'main')`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, err := s.GetRepo(ctx, "old/repo")
	if err != nil || r.Forge != "" || r.InstallationID != 9 || r.DefaultBranch != "main" {
		t.Fatalf("%+v %v", r, err)
	}
	r.Forge = "bitbucket"
	if err := s.UpsertRepo(ctx, r); err != nil {
		t.Fatal(err)
	}
	if r, _ = s.GetRepo(ctx, "old/repo"); r.Forge != "bitbucket" {
		t.Fatalf("%+v", r)
	}
	s.DeleteRepo(ctx, "old/repo")
}

// The database connection goes through Pledge's own TLS settings: the group
// it negotiated is recorded, and strict mode refuses a server with no hybrid.
func TestPostgresTLSIsRecorded(t *testing.T) {
	dsn := os.Getenv("PLEDGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PLEDGE_TEST_DATABASE_URL to run")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("sslmode", "require")
	u.RawQuery = q.Encode()
	saved := selftls.Default
	defer func() { selftls.Default = saved }()

	selftls.Default = &selftls.Conns{}
	s, err := OpenPostgres(context.Background(), u.String())
	if err != nil {
		t.Skipf("server does not accept TLS: %v", err)
	}
	s.Close()
	seen := selftls.Default.Seen()
	if len(seen) == 0 || seen[0].Peer != u.Hostname() || seen[0].Group == "" {
		t.Fatalf("database handshake not recorded: %+v", seen)
	}
	t.Logf("database negotiated %s (hybrid %v)", seen[0].Group, seen[0].Hybrid)

	selftls.Default = &selftls.Conns{Strict: true}
	s, err = OpenPostgres(context.Background(), u.String())
	if seen[0].Hybrid {
		if err != nil {
			t.Fatalf("strict mode refused a hybrid database server: %v", err)
		}
		s.Close()
	} else if err == nil || !strings.Contains(err.Error(), "strict") {
		t.Fatalf("strict mode connected to a database server with no hybrid: %v", err)
	}
}
