package rust

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/verify"
)

const clientSrc = "fn cfg() -> rustls::ClientConfig { todo!() }\n"

// clientKXTree is a crate on aws-lc-rs whose client writes its group list in code.
func clientKXTree(rustls string, groups ...string) map[string]string {
	files := kxTree(rustls, groups...)
	files["src/main.rs"] = strings.ReplaceAll(files["src/main.rs"], "ServerConfig", "ClientConfig")
	return files
}

func clientManifestTree(rustls, dep string) map[string]string {
	files := manifestTree(rustls, dep)
	files["src/main.rs"] = clientSrc
	return files
}

// proxy-scraper-checker builds the rustls client it checks proxies with on
// aws-lc-rs and, for that profile, narrows the provider's groups to X25519,
// P-256 and P-384. The crate builds no server configuration.
func TestDetectOutboundProxyScraperChecker(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.ProxyScraperChecker)
	by := map[string]finding.Endpoint{}
	for _, e := range detect(t, dir) {
		by[e.File] = e
	}
	kx := by["src/http.rs"]
	if kx.Line != 38 || kx.Direction != finding.Outbound || !reflect.DeepEqual(kx.Groups, []string{"X25519", "P-256", "P-384"}) {
		t.Fatalf("kx %+v", kx)
	}
	if code := finding.Classify(kx, aligned()).Code; code != finding.ClientPinned {
		t.Errorf("classified %s, want %s", code, finding.ClientPinned)
	}
	man := by["Cargo.toml"]
	if man.Direction != finding.Outbound || man.Attrs["provider"] != "aws-lc-rs" || man.Attrs["rustls"] != "0.23.46" || man.Attrs["prefer_post_quantum"] != "true" {
		t.Errorf("manifest %+v", man)
	}
}

// The extract of an outbound endpoint is a client: the same rustls release,
// provider features and group list, and a ClientConfig instead of a server.
func TestExtractClientProxyScraperChecker(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.ProxyScraperChecker)
	ep := endpointIn(t, dir, "src/http.rs")
	x, err := planExtract(siteOf(t, dir, ep))
	if err != nil {
		t.Fatal(err)
	}
	if want := `rustls = { version = "=0.23.46", default-features = false, features = ["std", "tls12", "aws_lc_rs", "prefer-post-quantum"] }`; !strings.Contains(x.manifest, want) {
		t.Errorf("manifest lacks %s:\n%s", want, x.manifest)
	}
	for _, want := range []string{"rustls::ClientConfig::builder_with_provider", "kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519, rustls::crypto::aws_lc_rs::kx_group::SECP256R1, rustls::crypto::aws_lc_rs::kx_group::SECP384R1]", "ClientConnection::new", "/pledge/roots.pem"} {
		if !strings.Contains(x.mainRS, want) {
			t.Errorf("main.rs lacks %q:\n%s", want, x.mainRS)
		}
	}
	if strings.Contains(x.mainRS, "ServerConfig") || strings.Contains(x.mainRS, "TcpListener") {
		t.Errorf("an outbound endpoint is tested with a client:\n%s", x.mainRS)
	}
	if aws := x.pins["aws-lc-rs"]; aws != "1.19.0" {
		t.Errorf("pins %v", x.pins)
	}
	// The manifest endpoint of the same crate uses the provider's defaults.
	man, err := planExtract(siteOf(t, dir, endpointIn(t, dir, "Cargo.toml")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(man.mainRS, "rustls::ClientConfig::builder()") || strings.Contains(man.mainRS, "kx_groups") || man.key() == x.key() {
		t.Errorf("manifest extract:\n%s", man.mainRS)
	}
}

// A group list laid out one group per line keeps its layout.
func TestRecipeMultiLineGroupList(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.ProxyScraperChecker)
	before := read(t, dir, "src/http.rs")
	ch, err := Stack{}.Fix(repo.Open(dir), endpointIn(t, dir, "src/http.rs"), aligned(), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-rustls::crypto::aws_lc_rs::kx_group::X25519,", "+rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,",
		"-rustls::crypto::aws_lc_rs::kx_group::SECP256R1,", "+rustls::crypto::aws_lc_rs::kx_group::SECP384R1,",
	}
	got := changed(before, read(t, dir, "src/http.rs"))
	if len(got) < 4 || !reflect.DeepEqual(got[:4], want) {
		t.Errorf("diff %q", got)
	}
	after := read(t, dir, "src/http.rs")
	if !strings.Contains(after, "        provider.kx_groups = vec![\n            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,\n            rustls::crypto::aws_lc_rs::kx_group::SECP384R1,\n        ];\n") {
		t.Errorf("layout not kept:\n%s", after)
	}
	if !strings.Contains(strings.Join(ch.Notes, "\n"), "outbound connection") {
		t.Errorf("notes lack the outbound note: %q", ch.Notes)
	}
}

// Outbound endpoints are rigged as clients; there is no listener.
func TestRigOutboundIsClient(t *testing.T) {
	needCargo(t)
	dir := writeTree(t, clientKXTree("0.23.46", "X25519", "SECP256R1"))
	rigs, err := Stack{}.Rig(repo.Open(dir), endpointIn(t, dir, "src/main.rs"))
	if err != nil {
		t.Fatal(err)
	}
	rig := rigs[0]
	if rig.Client == nil || len(rig.Client.Connect) == 0 || rig.Client.Connect[0] != "/pledge/client" || rig.Port != 0 {
		t.Fatalf("rig %+v", rig)
	}
	var roots, bin bool
	for _, f := range rig.Files {
		roots = roots || f.Container == "/pledge/roots.pem" && f.Cert == "roots"
		bin = bin || f.Container == "/pledge/client" && string(f.Content[:4]) == "\x7fELF" && f.Mode&0o111 != 0
	}
	if !roots || !bin {
		t.Errorf("files %+v", rig.Files)
	}
	notes := strings.Join(rig.Notes, "\n")
	for _, w := range []string{"rustls client", "not the repository's own binary", "no server the application talks to was contacted"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
}

// A file that builds a provider but no configuration has no direction.
func TestRigUndeterminedDirection(t *testing.T) {
	files := kxTree("0.23.46", "X25519")
	files["src/main.rs"] = "use rustls::crypto::{aws_lc_rs, CryptoProvider};\nfn p() -> CryptoProvider {\n    CryptoProvider { kx_groups: vec![aws_lc_rs::kx_group::X25519], ..aws_lc_rs::default_provider() }\n}\n"
	dir := writeTree(t, files)
	_, err := Stack{}.Rig(repo.Open(dir), endpointIn(t, dir, "src/main.rs"))
	var no *stack.ErrNoRig
	if !errors.As(err, &no) || !strings.Contains(no.Reason, "used elsewhere") {
		t.Errorf("want no rig, got %v", err)
	}
}

// observeClient runs the client suite against the extract of one endpoint.
func observeClient(t *testing.T, dir string, ep finding.Endpoint, p policy.Profile) *harness.Report {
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
	res, err := sess.Run(context.Background(), dir, rigs[0], verify.Options{KX: kx})
	if err != nil {
		t.Fatal(err)
	}
	return res.Report
}

// What a rustls client offers, read from the ClientHello it sends to the
// client suite's test servers. The expectations were written before the
// first run; where the run disagreed, the comment says so.
func TestMeasuredRustlsClient(t *testing.T) {
	needCargo(t)
	needDocker(t)
	for _, c := range []struct {
		name   string
		files  map[string]string
		file   string
		offers string // C5 observed: supported_groups in order
		shares string // C2 observed
		c1     string // what the all-groups server negotiated
	}{
		{name: "ring", files: clientManifestTree("0.23.46", `rustls = { version = "0.23", features = ["ring"], default-features = false }`), file: "Cargo.toml",
			offers: "X25519, P-256, P-384", shares: "key share X25519, no retry", c1: "X25519"},
		{name: "aws-lc-rs with prefer-post-quantum", files: clientManifestTree("0.23.46", `rustls = { version = "0.23", features = ["aws-lc-rs", "prefer-post-quantum"], default-features = false }`), file: "Cargo.toml",
			offers: "X25519MLKEM768, X25519, P-256, P-384", shares: "key share X25519MLKEM768, X25519, no retry", c1: "X25519MLKEM768"},
		// Written before the first run as "key share X25519, no retry" and
		// X25519. Measured: the reference server (Go 1.27, hybrid first)
		// asks for a retry, so the hybrid is negotiated after a second
		// ClientHello and C2 fails.
		{name: "aws-lc-rs without prefer-post-quantum", files: clientManifestTree("0.23.46", `rustls = { version = "0.23", features = ["aws-lc-rs"], default-features = false }`), file: "Cargo.toml",
			offers: "X25519, P-256, P-384, X25519MLKEM768", shares: "key share X25519, retried", c1: "X25519MLKEM768"},
		{name: "kx_groups for aligned", files: clientKXTree("0.23.46", "X25519MLKEM768", "SECP384R1"), file: "src/main.rs",
			offers: "X25519MLKEM768, P-384", shares: "key share X25519MLKEM768, no retry", c1: "X25519MLKEM768"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := writeTree(t, c.files)
			rep := observeClient(t, dir, endpointIn(t, dir, c.file), policy.Aligned)
			t.Logf("pass=%v %s", rep.Pass, summary(rep))
			if got := observed(rep, "C5"); got != c.offers {
				t.Errorf("offers %s, expected %s", got, c.offers)
			}
			if got := observed(rep, "C2"); got != c.shares {
				t.Errorf("C2 %s, expected %s", got, c.shares)
			}
			if got := observed(rep, "C1"); got != c.c1 {
				t.Errorf("C1 %s, expected %s", got, c.c1)
			}
		})
	}
}

// The whole loop on a real repository: the client's ClientHello confirms
// the pin, the group list is rewritten, and the edited list passes.
func TestEngineProxyScraperChecker(t *testing.T) {
	needCargo(t)
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.ProxyScraperChecker)
	out, err := engine(t).Fix(context.Background(), dir, endpointIn(t, dir, "src/http.rs"), policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("status %s blocker %q attempts %+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.ClientPinned || !out.Finding.Confirmed || out.Before.Pass {
		t.Errorf("baseline must confirm the pin: %s", out.Finding.Code)
	}
	if b, a := observed(out.Before, "C1"), observed(out.After, "C1"); b != "X25519" || a != "X25519MLKEM768" {
		t.Errorf("C1 before %s after %s", b, a)
	}
	if b, a := observed(out.Before, "C5"), observed(out.After, "C5"); b != "X25519, P-256, P-384" || a != "X25519MLKEM768, P-384" {
		t.Errorf("C5 before %s after %s", b, a)
	}
	if !strings.Contains(out.Diff, "+            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,") || len(out.ChangedFiles) != 1 {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if notes := strings.Join(out.Notes, "\n"); !strings.Contains(notes, stack.OutboundNote) {
		t.Errorf("notes:\n%s", notes)
	}
}

// The crate's manifest: the provider's default list carries the hybrid
// first but also X25519 and P-256, which the default profile drops. No
// Cargo feature narrows it, so the outcome is a blocker; a policy that
// allows those groups finds the client ready.
func TestEngineProxyScraperCheckerManifest(t *testing.T) {
	needCargo(t)
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.ProxyScraperChecker)
	out, err := engine(t).Fix(context.Background(), dir, endpointIn(t, dir, "Cargo.toml"), policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Blocked || out.Diff != "" {
		t.Fatalf("status %s blocker %q diff %q", out.Status, out.Blocker, out.Diff)
	}
	for _, w := range []string{"C1 and C2 pass", "C5", "ClientConfig::builder_with_provider", "X25519MLKEM768, SECP384R1"} {
		if !strings.Contains(out.Blocker, w) {
			t.Errorf("blocker lacks %q:\n%s", w, out.Blocker)
		}
	}
	pol, err := policy.Parse([]byte("version: 1\nkey_exchange:\n  profile: compatible\n  exceptions: [P-256]\n"))
	if err != nil {
		t.Fatal(err)
	}
	out, err = engine(t).Fix(context.Background(), dir, endpointIn(t, dir, "Cargo.toml"), pol)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Ready {
		t.Errorf("status %s blocker %q failed %v", out.Status, out.Blocker, out.Before.Failed())
	}
}
