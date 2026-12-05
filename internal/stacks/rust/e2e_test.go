package rust

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/verify"
)

const serverSrc = "fn cfg() -> rustls::ServerConfig { todo!() }\n"

func lockFor(rustls string) string {
	return "[[package]]\nname = \"rustls\"\nversion = \"" + rustls + "\"\n"
}

// kxTree is a crate on aws-lc-rs whose server writes its group list in code.
func kxTree(rustls string, groups ...string) map[string]string {
	var items []string
	for _, g := range groups {
		items = append(items, "aws_lc_rs::kx_group::"+g)
	}
	return map[string]string{
		"Cargo.toml":  "[package]\nname = \"svc\"\n\n[dependencies]\nrustls = { version = \"" + rustls + "\", features = [\"aws-lc-rs\"], default-features = false }\n",
		"Cargo.lock":  lockFor(rustls),
		"src/main.rs": "use rustls::crypto::{aws_lc_rs, CryptoProvider};\nfn cfg() -> rustls::ServerConfig {\n    let provider = CryptoProvider {\n        kx_groups: vec![" + strings.Join(items, ", ") + "],\n        ..aws_lc_rs::default_provider()\n    };\n    todo!()\n}\n",
	}
}

func manifestTree(rustls, dep string) map[string]string {
	return map[string]string{
		"Cargo.toml":  "[package]\nname = \"svc\"\n\n[dependencies]\n" + dep + "\n",
		"Cargo.lock":  lockFor(rustls),
		"src/main.rs": serverSrc,
	}
}

func endpointIn(t *testing.T, dir, file string) finding.Endpoint {
	t.Helper()
	for _, e := range detect(t, dir) {
		if e.File == file {
			return e
		}
	}
	t.Fatalf("no endpoint in %s", file)
	return finding.Endpoint{}
}

// observe runs the handshake suite against the extract of one endpoint.
func observe(t *testing.T, dir string, ep finding.Endpoint, p policy.Profile) *harness.Report {
	t.Helper()
	kx, err := policy.ProfileKX(p)
	if err != nil {
		t.Fatal(err)
	}
	rigs, err := Stack{}.Rig(repo.Open(dir), ep)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := verify.NewSession(&sandbox.Docker{})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	sess.ExternalClients = false
	res, err := sess.Run(context.Background(), dir, rigs[0], verify.Options{KX: kx})
	if err != nil {
		t.Fatal(err)
	}
	return res.Report
}

func summary(rep *harness.Report) string {
	var parts []string
	for _, tt := range rep.Tests {
		mark := "ok"
		if !tt.Pass {
			mark = "FAIL"
		}
		parts = append(parts, fmt.Sprintf("%s=%s[%s]", tt.ID, tt.Observed, mark))
	}
	return strings.Join(parts, " ")
}

func observed(rep *harness.Report, id string) string {
	tt, _ := rep.Test(id)
	return tt.Observed
}

// What rustls negotiates, measured with the handshake suite against the
// generated server. These are observations, not expectations taken from
// documentation: when a rustls release behaves differently, this test says so.
func TestMeasuredRustls(t *testing.T) {
	needCargo(t)
	needDocker(t)
	all := []policy.Profile{policy.Aligned, policy.Compatible, policy.Strict}
	for _, c := range []struct {
		name  string
		files map[string]string
		file  string
		// t1 is what a modern client negotiates; t2 what a client gets that
		// supports the hybrid but sent only a classical key share.
		t1, t2 string
		passes []policy.Profile
	}{
		// ring has no ML-KEM: X25519, and no retry toward a hybrid.
		{name: "ring", files: manifestTree("0.23.46", `rustls = { version = "0.23", features = ["ring"], default-features = false }`), file: "Cargo.toml",
			t1: "X25519", t2: "X25519"},
		// aws-lc-rs with rustls' default features.
		{name: "aws-lc-rs default features", files: manifestTree("0.23.46", `rustls = "0.23"`), file: "Cargo.toml",
			t1: "X25519MLKEM768", t2: "retry:X25519MLKEM768"},
		// aws-lc-rs with default features off and no prefer-post-quantum. The
		// hybrid is then last in the provider's list, and it is still chosen:
		// every client of the suite lists the hybrid first. A client that
		// lists X25519 first is not part of the suite and was not measured.
		{name: "aws-lc-rs without prefer-post-quantum", files: manifestTree("0.23.46", `rustls = { version = "0.23", features = ["aws-lc-rs"], default-features = false }`), file: "Cargo.toml",
			t1: "X25519MLKEM768", t2: "retry:X25519MLKEM768"},
		// What the recipe writes for miniserve.
		{name: "aws-lc-rs with prefer-post-quantum", files: manifestTree("0.23.46", `rustls = { version = "0.23", features = ["aws-lc-rs", "prefer-post-quantum"], default-features = false }`), file: "Cargo.toml",
			t1: "X25519MLKEM768", t2: "retry:X25519MLKEM768"},
		// The first release the recipe accepts.
		{name: "0.23.27 without prefer-post-quantum", files: manifestTree("0.23.27", `rustls = { version = "0.23", features = ["aws-lc-rs"], default-features = false }`), file: "Cargo.toml",
			t1: "X25519MLKEM768", t2: "retry:X25519MLKEM768"},
		{name: "0.23.27 with prefer-post-quantum", files: manifestTree("0.23.27", `rustls = { version = "0.23", features = ["aws-lc-rs", "prefer-post-quantum"], default-features = false }`), file: "Cargo.toml",
			t1: "X25519MLKEM768", t2: "retry:X25519MLKEM768"},
		// A group list in code is what meets a profile.
		{name: "kx_groups for aligned", files: kxTree("0.23.46", "X25519MLKEM768", "SECP384R1"), file: "src/main.rs",
			t1: "X25519MLKEM768", t2: "retry:X25519MLKEM768", passes: []policy.Profile{policy.Aligned}},
		{name: "kx_groups for compatible", files: kxTree("0.23.46", "X25519MLKEM768", "X25519", "SECP384R1"), file: "src/main.rs",
			t1: "X25519MLKEM768", t2: "retry:X25519MLKEM768", passes: []policy.Profile{policy.Compatible}},
		{name: "kx_groups for strict", files: kxTree("0.23.46", "X25519MLKEM768"), file: "src/main.rs",
			t1: "X25519MLKEM768", t2: "retry:X25519MLKEM768", passes: []policy.Profile{policy.Strict}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := writeTree(t, c.files)
			ep := endpointIn(t, dir, c.file)
			for _, p := range all {
				rep := observe(t, dir, ep, p)
				t.Logf("%-10s pass=%v %s", p, rep.Pass, summary(rep))
				if got := observed(rep, "T1"); got != c.t1 {
					t.Errorf("%s: a modern client negotiated %s, measured before as %s", p, got, c.t1)
				}
				if got := observed(rep, "T2"); got != c.t2 {
					t.Errorf("%s: a classical key share got %s, measured before as %s", p, got, c.t2)
				}
				if s1, ok := rep.Test("S1"); !ok || !s1.Pass {
					t.Errorf("%s: the server's own log does not agree with the client: %+v", p, s1)
					if i := strings.Index(rep.Transcripts, "### S1 server log"); i >= 0 {
						t.Logf("S1 log (%d bytes): %q", len(rep.Transcripts)-i, rep.Transcripts[i:min(len(rep.Transcripts), i+600)])
					}
				}
				want := false
				for _, w := range c.passes {
					want = want || w == p
				}
				if rep.Pass != want {
					t.Errorf("%s: suite pass=%v, measured before as %v (failed %v)", p, rep.Pass, want, rep.Failed())
				}
			}
		})
	}
}

func engine(t *testing.T) *fix.Engine {
	return &fix.Engine{D: &sandbox.Docker{}, Log: t.Logf, NoExternalClients: true}
}

// miniserve under the default (aligned) profile: the baseline proves the
// finding, the provider change proves the hybrid, and the suite then shows
// the provider's default list accepting X25519 and P-256. No manifest edit
// narrows that list, so the outcome is a blocker and nothing is changed.
func TestEngineMiniserveAligned(t *testing.T) {
	needCargo(t)
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.Miniserve)
	before := read(t, dir, "Cargo.toml")
	out, err := engine(t).Fix(context.Background(), dir, detect(t, dir)[0], policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Blocked || out.Diff != "" {
		t.Fatalf("status %s diff %q blocker %q", out.Status, out.Diff, out.Blocker)
	}
	if out.Before == nil || out.Before.Negotiated != "X25519" || !out.Finding.Confirmed || out.Finding.Code != finding.LibTooOld {
		t.Fatalf("baseline %+v finding %s confirmed=%v", out.Before, out.Finding.Code, out.Finding.Confirmed)
	}
	if out.Live.StackVersion != "0.23.46" || out.Live.LibraryVersion != "0.17.14" {
		t.Errorf("live %+v: want rustls 0.23.46 on ring 0.17.14, as the test server reports", out.Live)
	}
	for _, w := range []string{"T1 and T2 pass", "T4", "T5", "kx_groups", "X25519MLKEM768, SECP384R1"} {
		if !strings.Contains(out.Blocker, w) {
			t.Errorf("blocker lacks %q:\n%s", w, out.Blocker)
		}
	}
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "extract:") || !strings.Contains(out.RigNotes[0], "not the repository's own binary") {
		t.Errorf("rig notes %q", out.RigNotes)
	}
	if read(t, dir, "Cargo.toml") != before {
		t.Error("the repository must not be edited")
	}
}

// The same repository under a policy that allows what the default provider
// accepts: the manifest edit is then a proved fix.
func TestEngineMiniserveWithExceptions(t *testing.T) {
	needCargo(t)
	needDocker(t)
	pol, err := policy.Parse([]byte("version: 1\nkey_exchange:\n  profile: compatible\n  exceptions: [P-256]\n"))
	if err != nil {
		t.Fatal(err)
	}
	dir := realrepo.Checkout(t, realrepo.Miniserve)
	out, err := engine(t).Fix(context.Background(), dir, detect(t, dir)[0], pol)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("status %s blocker %q after %+v", out.Status, out.Blocker, out.After)
	}
	if out.Before.Negotiated != "X25519" || out.After.Negotiated != "X25519MLKEM768" || observed(out.After, "T2") != "retry:X25519MLKEM768" {
		t.Errorf("before %s after %s T2 %s", out.Before.Negotiated, out.After.Negotiated, observed(out.After, "T2"))
	}
	if want := `+rustls = { version = "0.23", features = ["aws-lc-rs", "prefer-post-quantum"], optional = true, default-features = false }`; !strings.Contains(out.Diff, want) || len(out.ChangedFiles) != 1 {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if notes := strings.Join(out.Notes, "\n"); !strings.Contains(notes, "did not build this crate") || !strings.Contains(notes, "Cargo.lock") {
		t.Errorf("notes:\n%s", notes)
	}
	if rig := strings.Join(out.RigNotes, "\n"); !strings.Contains(rig, "aws-lc-rs") || !strings.Contains(rig, "Cargo chose") {
		t.Errorf("the rig notes must name the aws-lc-rs Cargo chose, since Cargo.lock has none:\n%s", rig)
	}
}

// static-web-server: the baseline is proved; which feature set ships is the
// project's decision, so the recipe stops at a blocker.
func TestEngineStaticWebServer(t *testing.T) {
	needCargo(t)
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.StaticWebServer)
	out, err := engine(t).Fix(context.Background(), dir, detect(t, dir)[0], policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "tls-ring") || !strings.Contains(out.Blocker, "tls-fips") {
		t.Fatalf("status %s diff %q blocker %q", out.Status, out.Diff, out.Blocker)
	}
	if out.Before == nil || out.Before.Negotiated != "X25519" || !out.Finding.Confirmed {
		t.Fatalf("baseline %+v", out.Before)
	}
}

// A group list written in code is fixed and proved under each profile.
func TestEngineGroupList(t *testing.T) {
	needCargo(t)
	needDocker(t)
	for _, c := range []struct {
		policy, want string
	}{
		{"version: 1\n", "vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::SECP384R1]"},
		{"version: 1\nkey_exchange:\n  profile: compatible\n", "vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP384R1]"},
		{"version: 1\nkey_exchange:\n  profile: strict\n", "vec![aws_lc_rs::kx_group::X25519MLKEM768]"},
	} {
		pol, err := policy.Parse([]byte(c.policy))
		if err != nil {
			t.Fatal(err)
		}
		dir := writeTree(t, kxTree("0.23.46", "X25519", "SECP256R1"))
		out, err := engine(t).Fix(context.Background(), dir, endpointIn(t, dir, "src/main.rs"), pol)
		if err != nil {
			t.Fatal(err)
		}
		if out.Status != fix.Fixed || out.After == nil || !out.After.Pass || !strings.Contains(out.Diff, c.want) {
			t.Errorf("%s: status %s blocker %q diff:\n%s", pol.KeyExchange.Profile, out.Status, out.Blocker, out.Diff)
			continue
		}
		if out.Before.Negotiated != "X25519" || out.After.Negotiated != "X25519MLKEM768" {
			t.Errorf("%s: before %s after %s", pol.KeyExchange.Profile, out.Before.Negotiated, out.After.Negotiated)
		}
	}
}
