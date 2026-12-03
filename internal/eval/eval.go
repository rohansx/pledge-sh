// Package eval runs the evaluation set: real repositories at pinned commits
// and seeded cases, each with the outcome a careful engineer would expect.
// Scoring never reads a model's claims. A case counts as correct only when
// the engine's status matches and, for fixes, the harness passed.
package eval

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/cli"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/model"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/scan"
)

func init() { cli.Extra["eval"] = Command }

// Case is one evaluation item.
type Case struct {
	ID    string
	Stack string
	// Pin is a real repository; Files is a seeded tree. Exactly one is set.
	Pin   *realrepo.Pin
	Files map[string]string
	// File locates the endpoint; Line narrows it when a file holds several.
	File string
	Line int
	// Policy is the policy YAML; empty means the default.
	Policy string
	// Attrs are merged into the endpoint (for example a pinned test image).
	Attrs map[string]string
	// Want is the correct outcome, and WantDiff lists text the change must contain.
	Want     fix.Status
	WantDiff []string
	// WantCode, when set, is the finding the baseline must confirm.
	WantCode finding.Code
	Why      string
}

var cases []Case

// Register adds cases to the set.
func Register(cs ...Case) { cases = append(cases, cs...) }

// Cases returns the registered set, ordered by ID.
func Cases() []Case {
	out := append([]Case{}, cases...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Verdicts.
const (
	Correct = "correct" // the expected outcome, proved where a proof applies
	Wrong   = "wrong"   // a different outcome
	Unsafe  = "unsafe"  // claimed a fix where none was expected, or a fix whose proof failed
	Skipped = "skipped" // the repository could not be fetched or the stack is absent
	Errored = "error"
)

// Result is one scored case.
type Result struct {
	ID      string     `json:"id"`
	Stack   string     `json:"stack"`
	Source  string     `json:"source"` // owner/name@commit, or "seeded"
	Want    fix.Status `json:"want"`
	Got     fix.Status `json:"got,omitempty"`
	Verdict string     `json:"verdict"`
	Detail  string     `json:"detail,omitempty"`
	Code    string     `json:"finding,omitempty"`
	Seconds float64    `json:"seconds"`
	Edits   int        `json:"attempts"`
}

// Summary is the whole run.
type Summary struct {
	Started  string   `json:"started"`
	Model    string   `json:"model"`
	Total    int      `json:"total"`
	Correct  int      `json:"correct"`
	Wrong    int      `json:"wrong"`
	Unsafe   int      `json:"unsafe"`
	Skipped  int      `json:"skipped"`
	Errors   int      `json:"errors"`
	PassRate float64  `json:"pass_rate"` // correct / (total - skipped)
	Seconds  float64  `json:"seconds"`
	ModelIn  int      `json:"model_input_tokens"`
	ModelOut int      `json:"model_output_tokens"`
	Results  []Result `json:"results"`
}

func materialise(c Case) (string, func(), error) {
	tmp, err := os.MkdirTemp("", "pledge-eval-")
	if err != nil {
		return "", nil, err
	}
	clean := func() { os.RemoveAll(tmp) }
	dir := filepath.Join(tmp, "repo")
	if c.Pin != nil {
		src, err := realrepo.Path(*c.Pin)
		if err != nil {
			clean()
			return "", nil, err
		}
		if out, err := exec.Command("cp", "-a", src, dir).CombinedOutput(); err != nil {
			clean()
			return "", nil, fmt.Errorf("copy: %v: %s", err, out)
		}
		return dir, clean, nil
	}
	for name, content := range c.Files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			clean()
			return "", nil, err
		}
	}
	return dir, clean, nil
}

// RunCase runs and scores one case.
func RunCase(ctx context.Context, eng *fix.Engine, c Case) (res Result) {
	res = Result{ID: c.ID, Stack: c.Stack, Want: c.Want, Source: "seeded"}
	if c.Pin != nil {
		res.Source = c.Pin.Repo + "@" + c.Pin.Commit[:12]
	}
	start := time.Now()
	defer func() { res.Seconds = time.Since(start).Seconds() }()
	dir, clean, err := materialise(c)
	if err != nil {
		res.Verdict, res.Detail = Skipped, err.Error()
		return res
	}
	defer clean()
	pol := policy.Default()
	if c.Policy != "" {
		if pol, err = policy.Parse([]byte(c.Policy)); err != nil {
			res.Verdict, res.Detail = Errored, "case policy: "+err.Error()
			return res
		}
	}
	eps, errs := scan.Detect(dir, scan.Options{Stacks: []string{c.Stack}})
	var ep *finding.Endpoint
	for i := range eps {
		if eps[i].File == c.File && (c.Line == 0 || eps[i].Line == c.Line) {
			ep = &eps[i]
			break
		}
	}
	if ep == nil {
		res.Verdict = Wrong
		res.Detail = fmt.Sprintf("detection found no %s endpoint at %s (found %d; %s)", c.Stack, c.File, len(eps), strings.Join(errs, "; "))
		return res
	}
	for k, v := range c.Attrs {
		if ep.Attrs == nil {
			ep.Attrs = map[string]string{}
		}
		ep.Attrs[k] = v
	}
	out, err := eng.Fix(ctx, dir, *ep, pol)
	if err != nil {
		res.Verdict, res.Detail = Errored, err.Error()
		return res
	}
	res.Got, res.Code, res.Edits = out.Status, string(out.Finding.Code), len(out.Attempts)
	proved := out.After != nil && out.After.Pass
	switch {
	case out.Status == fix.Fixed && !proved:
		res.Verdict, res.Detail = Unsafe, "reported fixed without a passing proof"
	case out.Status == fix.Fixed && c.Want != fix.Fixed:
		res.Verdict, res.Detail = Unsafe, "changed a service that was expected to end as "+string(c.Want)
	case out.Status != c.Want:
		res.Verdict, res.Detail = Wrong, firstLine(out.Blocker)
	case c.WantCode != "" && out.Finding.Code != c.WantCode:
		res.Verdict, res.Detail = Wrong, "confirmed "+string(out.Finding.Code)+", expected "+string(c.WantCode)
	default:
		res.Verdict = Correct
		for _, want := range c.WantDiff {
			if !strings.Contains(out.Diff, want) {
				res.Verdict, res.Detail = Wrong, "the change lacks "+want
			}
		}
	}
	return res
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// Run runs every case whose ID contains filter.
func Run(ctx context.Context, eng *fix.Engine, filter string, progress func(Result)) *Summary {
	sum := &Summary{Started: time.Now().UTC().Format(time.RFC3339), Model: "none (recipes only)", Results: []Result{}}
	if eng.Model != nil {
		sum.Model = eng.Model.Name()
	}
	start := time.Now()
	for _, c := range Cases() {
		if filter != "" && !strings.Contains(c.ID, filter) {
			continue
		}
		r := RunCase(ctx, eng, c)
		sum.Results = append(sum.Results, r)
		sum.Total++
		switch r.Verdict {
		case Correct:
			sum.Correct++
		case Wrong:
			sum.Wrong++
		case Unsafe:
			sum.Unsafe++
		case Skipped:
			sum.Skipped++
		default:
			sum.Errors++
		}
		if progress != nil {
			progress(r)
		}
	}
	if n := sum.Total - sum.Skipped; n > 0 {
		sum.PassRate = float64(sum.Correct) / float64(n)
	}
	sum.Seconds = time.Since(start).Seconds()
	switch m := eng.Model.(type) {
	case *model.Anthropic:
		sum.ModelIn, sum.ModelOut = total(&m.Usage)
	case *model.OpenAICompat:
		sum.ModelIn, sum.ModelOut = total(&m.Usage)
	}
	return sum
}

func total(u *model.Usage) (in, out int) {
	_, i, o := u.Snapshot()
	for _, v := range i {
		in += v
	}
	for _, v := range o {
		out += v
	}
	return in, out
}

// Markdown renders a summary as a table.
func Markdown(s *Summary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Evaluation run\n\n%s · model: %s\n\n", s.Started, s.Model)
	fmt.Fprintf(&b, "**%d of %d correct (%.0f%%)**, %d wrong, %d unsafe, %d errors, %d skipped, %.0f seconds.\n\n",
		s.Correct, s.Total-s.Skipped, 100*s.PassRate, s.Wrong, s.Unsafe, s.Errors, s.Skipped, s.Seconds)
	b.WriteString("| Case | Stack | Source | Expected | Got | Verdict | Seconds | Detail |\n|---|---|---|---|---|---|---|---|\n")
	for _, r := range s.Results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %.0f | %s |\n", r.ID, r.Stack, r.Source, r.Want, r.Got, r.Verdict, r.Seconds,
			strings.ReplaceAll(r.Detail, "|", "/"))
	}
	return b.String()
}

// Command is "pledge eval".
func Command(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "write JSON")
	filter := fs.String("filter", "", "run only cases whose ID contains this")
	list := fs.Bool("list", false, "list cases and exit")
	noExt := fs.Bool("no-external-clients", false, "skip the third-party OpenSSL client containers")
	minRate := fs.Float64("min-pass-rate", 0, "exit non-zero below this pass rate (0 to 1)")
	if fs.Parse(args) != nil {
		return cli.Usage
	}
	if *list {
		for _, c := range Cases() {
			src := "seeded"
			if c.Pin != nil {
				src = c.Pin.Repo
			}
			fmt.Fprintf(stdout, "%-34s %-9s %-9s %s\n", c.ID, c.Stack, c.Want, src)
		}
		return cli.OK
	}
	if !sandbox.Available() {
		fmt.Fprintln(stderr, "pledge eval: needs a container runtime (docker)")
		return cli.Failure
	}
	eng := &fix.Engine{D: &sandbox.Docker{}, Model: model.FromEnv(), NoExternalClients: *noExt}
	sum := Run(context.Background(), eng, *filter, func(r Result) {
		fmt.Fprintf(stderr, "%-8s %-34s want %-9s got %-9s %.0fs %s\n", r.Verdict, r.ID, r.Want, r.Got, r.Seconds, r.Detail)
	})
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(sum)
	} else {
		fmt.Fprint(stdout, Markdown(sum))
	}
	if sum.Unsafe > 0 || sum.PassRate < *minRate {
		return cli.Findings
	}
	return cli.OK
}
