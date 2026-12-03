// Package cli implements the pledge and kxproof commands. Both take their
// arguments and streams as parameters so tests can drive them directly.
package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/export"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/model"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/record"
	"github.com/pledge-dev/pledge/internal/render"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/scan"
	_ "github.com/pledge-dev/pledge/internal/stacks/all" // register every stack
	"github.com/pledge-dev/pledge/internal/stacks/jwt"
	"github.com/pledge-dev/pledge/internal/stacks/openssh"
)

// Exit codes.
const (
	OK       = 0
	Findings = 1 // open findings, or a failed proof
	Usage    = 2
	Failure  = 3
)

// Extra holds subcommands registered by other packages (serve, eval).
var Extra = map[string]func(args []string, stdout, stderr io.Writer) int{}

const usage = `pledge moves TLS, SSH and signing configuration to post-quantum algorithms and proves each change.

Usage:
  pledge scan    [-json] [-policy file] [-only file,...] [dir]     list endpoints and findings
  pledge fix     [-apply] [-endpoint id] [-out dir] [-key file] [dir]  fix findings and prove each fix
  pledge export  -format cyclonedx|sarif|csv [dir]                 write the inventory
  pledge import  file.cdx.json                                     judge another scanner's CycloneDX inventory
  pledge report  ssh|auth [-json] [-probe host:port,...] [dir]     SSH rotation readiness, or the token-signing report
  pledge keygen  [-key file] [-id name]                            create a record-signing key
  pledge record verify -pub file record.json                       check a record's signature
  pledge serve                                                     run the GitHub app and web interface
  pledge eval                                                      run the evaluation set
`

// Pledge runs the pledge command.
func Pledge(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return Usage
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "fix":
		return cmdFix(args[1:], stdout, stderr)
	case "export":
		return cmdExport(args[1:], stdout, stderr)
	case "import":
		return cmdImport(args[1:], stdout, stderr)
	case "report":
		return cmdReport(args[1:], stdout, stderr)
	case "keygen":
		return cmdKeygen(args[1:], stdout, stderr)
	case "record":
		return cmdRecord(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return OK
	}
	if fn, ok := Extra[args[0]]; ok {
		return fn(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "pledge: unknown command %q\n\n%s", args[0], usage)
	return Usage
}

func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func dirArg(fs *flag.FlagSet) string {
	if fs.NArg() > 0 {
		return fs.Arg(0)
	}
	return "."
}

func loadPolicy(dir, file string) (*policy.Policy, error) {
	if file == "" {
		return scan.LoadPolicy(dir)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return policy.Parse(data)
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func where(ep finding.Endpoint) string {
	if ep.Line > 0 {
		return fmt.Sprintf("%s:%d", ep.File, ep.Line)
	}
	return ep.File
}

func printFindings(w io.Writer, fs []finding.Finding) {
	for _, f := range fs {
		fmt.Fprintf(w, "%-11s %-24s %-10s %s\n", f.Status, f.Code, f.Endpoint.Stack, where(f.Endpoint))
		if f.Status != finding.StatusReady && f.Message != "" {
			fmt.Fprintf(w, "            %s\n", f.Message)
		}
	}
	c := scan.Count(fs)
	fmt.Fprintf(w, "\n%d endpoints: %d ready, %d pending, %d blocked, %d unverified, %d recorded\n",
		len(fs), c.Ready, c.Pending, c.Blocked, c.Unverified, c.Recorded)
}

func open(fs []finding.Finding) int {
	c := scan.Count(fs)
	return c.Pending + c.Blocked + c.Unverified
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := flags("scan", stderr)
	asJSON := fs.Bool("json", false, "write JSON")
	polFile := fs.String("policy", "", "policy file (default .pledge/policy.yaml)")
	only := fs.String("only", "", "comma-separated files; report only what they govern")
	stacks := fs.String("stacks", "", "comma-separated stack names")
	if fs.Parse(args) != nil {
		return Usage
	}
	dir := dirArg(fs)
	pol, err := loadPolicy(dir, *polFile)
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	res := scan.Run(dir, pol, scan.Options{Only: split(*only), Stacks: split(*stacks)}, time.Now())
	for _, e := range res.Errors {
		fmt.Fprintln(stderr, "pledge: warning:", e)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(res)
	} else {
		printFindings(stdout, res.Findings)
	}
	if open(res.Findings) > 0 {
		return Findings
	}
	return OK
}

func cmdExport(args []string, stdout, stderr io.Writer) int {
	fs := flags("export", stderr)
	format := fs.String("format", "cyclonedx", "cyclonedx, sarif or csv")
	polFile := fs.String("policy", "", "policy file")
	if fs.Parse(args) != nil {
		return Usage
	}
	dir := dirArg(fs)
	pol, err := loadPolicy(dir, *polFile)
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	res := scan.Run(dir, pol, scan.Options{}, time.Now())
	var data []byte
	switch *format {
	case "cyclonedx":
		abs, _ := filepath.Abs(dir)
		data, err = export.CycloneDX(res.Findings, filepath.Base(abs), time.Now())
	case "sarif":
		data, err = export.SARIF(res.Findings)
	case "csv":
		data = []byte(export.CSV(res.Findings))
	default:
		fmt.Fprintf(stderr, "pledge: unknown format %q\n", *format)
		return Usage
	}
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	stdout.Write(append(data, '\n'))
	return OK
}

func cmdImport(args []string, stdout, stderr io.Writer) int {
	fs := flags("import", stderr)
	asJSON := fs.Bool("json", false, "write JSON")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: pledge import file.cdx.json")
		return Usage
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	eps, err := export.ImportCycloneDX(data)
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	found := scan.Evaluate(eps, policy.Default(), time.Now())
	if *asJSON {
		json.NewEncoder(stdout).Encode(found)
	} else {
		printFindings(stdout, found)
	}
	if open(found) > 0 {
		return Findings
	}
	return OK
}

func defaultKey() string {
	if p := os.Getenv("PLEDGE_SIGNING_KEY"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pledge", "signing.key")
}

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flags("keygen", stderr)
	key := fs.String("key", defaultKey(), "where the private seed is kept")
	id := fs.String("id", "local-1", "key identifier written into records")
	if fs.Parse(args) != nil {
		return Usage
	}
	s, err := record.LoadOrCreateSigner(*key, *id)
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	pub := *key + ".pub"
	line := fmt.Sprintf("%s %s %s\n", s.Alg(), s.KeyID(), base64.StdEncoding.EncodeToString(s.PublicKey()))
	if err := os.WriteFile(pub, []byte(line), 0o644); err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	fmt.Fprintf(stdout, "key %s (%s)\nprivate seed: %s\npublic key:   %s\n", s.KeyID(), s.Alg(), *key, pub)
	return OK
}

// ReadKeyring reads public key lines: "ML-DSA-65 <key id> <base64>".
func ReadKeyring(path string) (record.Keyring, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ring := record.Keyring{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 3 {
			return nil, fmt.Errorf("%s: want \"<alg> <key id> <base64 key>\"", path)
		}
		key, err := base64.StdEncoding.DecodeString(f[2])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		ring[f[1]] = key
	}
	return ring, nil
}

func cmdRecord(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(stderr, "usage: pledge record verify -pub file record.json")
		return Usage
	}
	fs := flags("record verify", stderr)
	pub := fs.String("pub", defaultKey()+".pub", "public key file")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: pledge record verify -pub file record.json")
		return Usage
	}
	ring, err := ReadKeyring(*pub)
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	var rec record.Record
	if err := json.Unmarshal(data, &rec); err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	if err := rec.Verify(ring); err != nil {
		fmt.Fprintln(stdout, "INVALID:", err)
		return Findings
	}
	failed := 0
	for _, t := range rec.Tests {
		if !t.Pass && !t.Skipped {
			failed++
		}
	}
	fmt.Fprintf(stdout, "valid: %s, %s %s, status %s, %d tests, %d failed, signed by %s\n",
		rec.ID, rec.Endpoint.Stack, where(finding.Endpoint{File: rec.Endpoint.File, Line: rec.Endpoint.Line}), rec.Status, len(rec.Tests), failed, rec.Signature.KeyID)
	return OK
}

func gitHead(dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func cmdFix(args []string, stdout, stderr io.Writer) int {
	fs := flags("fix", stderr)
	apply := fs.Bool("apply", false, "apply passing fixes to the working tree")
	only := fs.String("endpoint", "", "fix only this endpoint id, or file path")
	outDir := fs.String("out", "", "where patches, pull request text and records go (default <dir>/.pledge/out)")
	key := fs.String("key", defaultKey(), "record-signing key")
	polFile := fs.String("policy", "", "policy file")
	noExt := fs.Bool("no-external-clients", false, "skip the third-party OpenSSL client containers")
	stacks := fs.String("stacks", "", "comma-separated stack names")
	if fs.Parse(args) != nil {
		return Usage
	}
	dir := dirArg(fs)
	pol, err := loadPolicy(dir, *polFile)
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	if !sandbox.Available() {
		fmt.Fprintln(stderr, "pledge: fix needs a container runtime (docker) to prove changes")
		return Failure
	}
	signer, err := record.LoadOrCreateSigner(*key, "local-1")
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	if *outDir == "" {
		*outDir = filepath.Join(dir, ".pledge", "out")
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	res := scan.Run(dir, pol, scan.Options{Stacks: split(*stacks)}, time.Now())
	eng := &fix.Engine{D: &sandbox.Docker{}, Model: model.FromEnv(), NoExternalClients: *noExt,
		SmokeCmd: pol.Service.TestCommand,
		Log:      func(f string, a ...any) { fmt.Fprintf(stderr, "  "+f+"\n", a...) }}
	head := gitHead(dir)
	abs, _ := filepath.Abs(dir)
	code := OK
	done := 0
	for _, f := range res.Findings {
		ep := f.Endpoint
		// Fixable findings, and endpoints a static scan could not judge, both
		// go through the engine: its baseline handshake settles the second kind.
		if (f.Status != finding.StatusFixable && f.Status != finding.StatusUnverified) || ep.Layer == "policy" {
			continue
		}
		if *only != "" && *only != ep.ID && *only != ep.File {
			continue
		}
		done++
		fmt.Fprintf(stdout, "%s %s (%s)\n", f.Code, where(ep), ep.Stack)
		out, err := eng.Fix(context.Background(), dir, ep, pol)
		if err != nil {
			fmt.Fprintf(stdout, "  error: %v\n", err)
			code = Failure
			continue
		}
		rec := record.FromOutcome(out, filepath.Base(abs), head, "", time.Now())
		if err := rec.Sign(signer); err != nil {
			fmt.Fprintln(stderr, "pledge:", err)
			return Failure
		}
		base := filepath.Join(*outDir, ep.ID)
		recJSON, _ := json.MarshalIndent(rec, "", "  ")
		os.WriteFile(base+".record.json", append(recJSON, '\n'), 0o644)
		switch out.Status {
		case fix.Fixed, fix.Proposed:
			pr := render.PullRequest(out, rec, "")
			os.WriteFile(base+".patch", []byte(out.Diff), 0o644)
			os.WriteFile(base+".pr.md", []byte("# "+pr.Title+"\n\n"+pr.Body), 0o644)
			fmt.Fprintf(stdout, "  %s: %s\n  patch %s.patch, record %s\n", out.Status, out.Summary, base, rec.ID)
			if *apply && out.Status == fix.Fixed {
				cmd := exec.Command("git", "apply", "--whitespace=nowarn", base+".patch")
				cmd.Dir = dir
				if msg, err := cmd.CombinedOutput(); err != nil {
					fmt.Fprintf(stdout, "  could not apply: %s\n", strings.TrimSpace(string(msg)))
					code = Failure
				} else {
					fmt.Fprintf(stdout, "  applied to %s\n", strings.Join(out.ChangedFiles, ", "))
				}
			}
		case fix.Ready:
			fmt.Fprintf(stdout, "  ready: the running service already meets the policy; record %s\n", rec.ID)
		default:
			is := render.Issue(out)
			os.WriteFile(base+".issue.md", []byte("# "+is.Title+"\n\n"+is.Body), 0o644)
			fmt.Fprintf(stdout, "  %s: %s\n", out.Status, firstNonEmpty(out.Blocker, out.Finding.Blocker, "no change passed every test"))
			if code == OK {
				code = Findings
			}
		}
	}
	if done == 0 {
		fmt.Fprintln(stdout, "nothing to fix")
	}
	return code
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// KXProof runs the open-source harness against any reachable TLS endpoint.
func KXProof(args []string, stdout, stderr io.Writer) int {
	fs := flags("kxproof", stderr)
	profile := fs.String("profile", "aligned", "aligned, compatible, strict or cnsa2")
	sni := fs.String("sni", "", "server name (default: the host)")
	health := fs.String("health", "", "HTTPS path that must answer below 500, e.g. /healthz")
	asJSON := fs.Bool("json", false, "write the full report as JSON")
	transcripts := fs.String("transcripts", "", "write raw handshake transcripts to this file")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: kxproof [-profile aligned] [-sni name] [-health /path] [-json] host:port\n\nProves, with real handshakes, which key exchange a TLS server negotiates with\nhybrid, classical and legacy clients, and whether a hybrid-capable client can\nbe pushed to a classical group.")
		fs.PrintDefaults()
	}
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		fs.Usage()
		return Usage
	}
	kx, err := policy.ProfileKX(policy.Profile(*profile))
	if err != nil {
		fmt.Fprintln(stderr, "kxproof:", err)
		return Usage
	}
	addr := fs.Arg(0)
	if !strings.Contains(addr, ":") {
		addr += ":443"
	}
	rep, err := harness.Run(harness.Options{Addr: addr, ServerName: *sni, KX: kx, HealthPath: *health})
	if err != nil {
		fmt.Fprintln(stderr, "kxproof:", err)
		return Failure
	}
	if *transcripts != "" {
		data, _ := json.MarshalIndent(rep.Transcripts, "", "  ")
		os.WriteFile(*transcripts, data, 0o644)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
	} else {
		fmt.Fprintf(stdout, "%s, profile %s\n\n", rep.Target, rep.Profile)
		for _, t := range rep.Tests {
			mark := "PASS"
			switch {
			case t.Skipped:
				mark = "SKIP"
			case !t.Pass:
				mark = "FAIL"
			}
			fmt.Fprintf(stdout, "%s  %-3s %-52s %s\n", mark, t.ID, t.Name, t.Observed)
			if !t.Pass && !t.Skipped {
				fmt.Fprintf(stdout, "          expected %s. %s\n", t.Expected, t.Detail)
			}
		}
		verdict := "PASS"
		if !rep.Pass {
			verdict = "FAIL"
		}
		fmt.Fprintf(stdout, "\n%s  transcripts sha256 %s\n", verdict, rep.TranscriptsSHA256)
	}
	if !rep.Pass {
		return Findings
	}
	return OK
}

// cmdReport prints the two reports that guide changes Pledge will not make
// by itself: which clients a host key rotation would lock out, and where
// tokens are signed with classical algorithms.
func cmdReport(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "ssh" && args[0] != "auth") {
		fmt.Fprintln(stderr, "usage: pledge report ssh|auth [-json] [dir]")
		return Usage
	}
	fs := flags("report "+args[0], stderr)
	asJSON := fs.Bool("json", false, "write JSON")
	probe := fs.String("probe", "", "ssh only: comma-separated host:port servers to probe live")
	polFile := fs.String("policy", "", "policy file")
	if fs.Parse(args[1:]) != nil {
		return Usage
	}
	dir := dirArg(fs)
	pol, err := loadPolicy(dir, *polFile)
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	var md string
	var js []byte
	clean := true
	if args[0] == "ssh" {
		rep := openssh.CompatReport(repo.Open(dir), split(*probe))
		md, clean = rep.Markdown(), rep.Clean()
		js, err = rep.JSON()
	} else {
		abs, _ := filepath.Abs(dir)
		rep, rerr := jwt.BlockerReport(repo.Open(dir), filepath.Base(abs), pol, nil)
		if rerr != nil {
			fmt.Fprintln(stderr, "pledge:", rerr)
			return Failure
		}
		md = rep.Markdown()
		js, err = rep.JSON()
	}
	if err != nil {
		fmt.Fprintln(stderr, "pledge:", err)
		return Failure
	}
	if *asJSON {
		stdout.Write(append(js, '\n'))
	} else {
		fmt.Fprintln(stdout, md)
	}
	if !clean {
		return Findings
	}
	return OK
}
