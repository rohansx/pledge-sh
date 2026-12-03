package harness

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/testutil"
)

func kx(t *testing.T, p policy.Profile) policy.KX {
	t.Helper()
	k, err := policy.ProfileKX(p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func byID(r *Report) map[string]Test {
	m := map[string]Test{}
	for _, x := range r.Tests {
		m[x.ID] = x
	}
	return m
}

func failed(r *Report) []string {
	var out []string
	for _, x := range r.Tests {
		if !x.Pass && !x.Skipped {
			out = append(out, x.ID)
		}
	}
	return out
}

var (
	alignedGroups    = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}
	compatibleGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP384}
	strictGroups     = []tls.CurveID{tls.X25519MLKEM768}
	cnsaGroups       = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.CurveP384}
	classicalGroups  = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
)

func TestEachProfilePassesItsOwnServer(t *testing.T) {
	for prof, groups := range map[policy.Profile][]tls.CurveID{
		policy.Aligned: alignedGroups, policy.Compatible: compatibleGroups,
		policy.Strict: strictGroups, policy.CNSA2: cnsaGroups,
	} {
		addr := testutil.HTTPSServer(t, groups, tls.VersionTLS12, tls.VersionTLS13)
		rep, err := Run(Options{Addr: addr, ServerName: "kx.test", KX: kx(t, prof), HealthPath: "/"})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Pass {
			b, _ := json.MarshalIndent(rep, "", " ")
			t.Errorf("%s server failed %v under its own profile\n%s", prof, failed(rep), b)
		}
		ids := byID(rep)
		for _, id := range []string{"T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8"} {
			if _, ok := ids[id]; !ok {
				t.Errorf("%s: report lacks %s", prof, id)
			}
		}
	}
}

func TestClassicalServerFailsT1T2T4T5(t *testing.T) {
	addr := testutil.HTTPSServer(t, classicalGroups, tls.VersionTLS12, tls.VersionTLS13)
	rep, err := Run(Options{Addr: addr, ServerName: "kx.test", KX: kx(t, policy.Aligned)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pass {
		t.Fatal("classical server passed")
	}
	ids := byID(rep)
	for _, id := range []string{"T1", "T2", "T4", "T5"} {
		if ids[id].Pass {
			t.Errorf("%s should fail on a classical server", id)
		}
	}
	if ids["T1"].Observed != "X25519" {
		t.Errorf("T1 observed %q", ids["T1"].Observed)
	}
	if !ids["T3"].Pass {
		t.Error("T3 should pass: P-384 clients connect")
	}
	if rep.Negotiated != "X25519" {
		t.Errorf("Negotiated = %q", rep.Negotiated)
	}
}

func TestProfileMismatch(t *testing.T) {
	// An aligned server judged under compatible refuses X25519-only clients.
	addr := testutil.HTTPSServer(t, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	rep, _ := Run(Options{Addr: addr, ServerName: "kx.test", KX: kx(t, policy.Compatible)})
	if got := failed(rep); len(got) != 1 || got[0] != "T4" {
		t.Fatalf("failed = %v, want [T4]", got)
	}
	// A compatible server judged under strict accepts clients it must refuse.
	addr = testutil.HTTPSServer(t, compatibleGroups, tls.VersionTLS12, tls.VersionTLS13)
	rep, _ = Run(Options{Addr: addr, ServerName: "kx.test", KX: kx(t, policy.Strict)})
	ids := byID(rep)
	if ids["T3"].Pass || ids["T4"].Pass {
		t.Fatalf("strict must refuse classical-only clients: %v", failed(rep))
	}
}

func TestTLS12Disable(t *testing.T) {
	k := kx(t, policy.Aligned)
	k.TLS12 = "disable"
	addr := testutil.HTTPSServer(t, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	rep, _ := Run(Options{Addr: addr, ServerName: "kx.test", KX: k})
	if byID(rep)["T6"].Pass {
		t.Fatal("T6 must fail: TLS 1.2 still accepted but policy says disable")
	}
	addr = testutil.HTTPSServer(t, alignedGroups, tls.VersionTLS13, tls.VersionTLS13)
	rep, _ = Run(Options{Addr: addr, ServerName: "kx.test", KX: k})
	if !rep.Pass {
		t.Fatalf("TLS 1.3-only server should pass with tls12: disable: %v", failed(rep))
	}
}

func TestBaselineComparison(t *testing.T) {
	cert, _, _ := testutil.SelfSigned(t, "kx.test")
	before := testutil.HTTPSServerWithCert(t, cert, classicalGroups, tls.VersionTLS12, tls.VersionTLS13)
	base, err := Run(Options{Addr: before, ServerName: "kx.test", KX: kx(t, policy.Aligned)})
	if err != nil {
		t.Fatal(err)
	}
	// Same certificate, fixed groups: T8 passes and "before" values are filled.
	after := testutil.HTTPSServerWithCert(t, cert, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	rep, _ := Run(Options{Addr: after, ServerName: "kx.test", KX: kx(t, policy.Aligned), Baseline: base})
	if !rep.Pass {
		t.Fatalf("failed: %v", failed(rep))
	}
	ids := byID(rep)
	if ids["T1"].Before != "X25519" || ids["T1"].Observed != "X25519MLKEM768" {
		t.Fatalf("T1 before/after = %q/%q", ids["T1"].Before, ids["T1"].Observed)
	}
	if ids["T4"].Before != "connected" || ids["T4"].Observed != "refused" {
		t.Fatalf("T4 before/after = %q/%q", ids["T4"].Before, ids["T4"].Observed)
	}
	// Different certificate: authentication changed, T8 must fail.
	other := testutil.HTTPSServer(t, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	rep, _ = Run(Options{Addr: other, ServerName: "kx.test", KX: kx(t, policy.Aligned), Baseline: base})
	if byID(rep)["T8"].Pass {
		t.Fatal("T8 must fail when the certificate chain changes")
	}
	// TLS 1.2 dropped relative to baseline while policy says keep: T6 fails.
	no12 := testutil.HTTPSServerWithCert(t, cert, alignedGroups, tls.VersionTLS13, tls.VersionTLS13)
	rep, _ = Run(Options{Addr: no12, ServerName: "kx.test", KX: kx(t, policy.Aligned), Baseline: base})
	if byID(rep)["T6"].Pass {
		t.Fatal("T6 must fail when TLS 1.2 behaviour changes from baseline")
	}
}

func TestHooksT7T9(t *testing.T) {
	addr := testutil.HTTPSServer(t, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	rep, _ := Run(Options{Addr: addr, ServerName: "kx.test", KX: kx(t, policy.Aligned), HealthPath: "/healthz",
		ConfigTest: func() (string, error) { return "syntax is ok", nil },
		Smoke:      func() (string, error) { return "FAIL: TestX", errors.New("exit status 1") },
	})
	ids := byID(rep)
	if !ids["T7"].Pass {
		t.Fatalf("T7: %+v", ids["T7"])
	}
	if ids["T9"].Pass || ids["T9"].Skipped || !strings.Contains(ids["T9"].Detail, "FAIL: TestX") {
		t.Fatalf("T9: %+v", ids["T9"])
	}
	rep, _ = Run(Options{Addr: addr, ServerName: "kx.test", KX: kx(t, policy.Aligned),
		ConfigTest: func() (string, error) { return "unknown directive", errors.New("exit 1") }})
	ids = byID(rep)
	if ids["T7"].Pass {
		t.Fatal("T7 must fail when the config test fails")
	}
	if !ids["T9"].Skipped {
		t.Fatal("T9 is skipped when no smoke test is configured")
	}
}

func TestExceptionAllowsP256(t *testing.T) {
	k := kx(t, policy.Aligned)
	g := append([]tls.CurveID{}, alignedGroups...)
	g = append(g, tls.CurveP256)
	addr := testutil.HTTPSServer(t, g, tls.VersionTLS12, tls.VersionTLS13)
	rep, _ := Run(Options{Addr: addr, ServerName: "kx.test", KX: k})
	if byID(rep)["T5"].Pass {
		t.Fatal("T5 must fail without exception")
	}
	k.Exceptions = append(k.Exceptions, 23)
	rep, _ = Run(Options{Addr: addr, ServerName: "kx.test", KX: k})
	if !byID(rep)["T5"].Pass {
		t.Fatal("T5 must pass with a P-256 exception")
	}
}

func TestUnreachable(t *testing.T) {
	if _, err := Run(Options{Addr: "127.0.0.1:1", KX: kx(t, policy.Aligned)}); err == nil {
		t.Fatal("want error for unreachable target")
	}
}

func TestReportJSONAndTranscripts(t *testing.T) {
	addr := testutil.HTTPSServer(t, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	rep, _ := Run(Options{Addr: addr, ServerName: "kx.test", KX: kx(t, policy.Aligned)})
	if len(rep.TranscriptsSHA256) != 64 || !strings.Contains(rep.Transcripts, "ClientHello") {
		t.Fatal("transcripts missing")
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "ClientHello groups") {
		t.Fatal("raw transcripts must not be inlined in the JSON report")
	}
	var back Report
	if err := json.Unmarshal(b, &back); err != nil || back.Profile != "aligned" || len(back.Tests) != len(rep.Tests) {
		t.Fatalf("round trip: %v", err)
	}
}
