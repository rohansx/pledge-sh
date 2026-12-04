package rust

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
)

// withoutCargo makes the stack behave as on a worker with no Rust toolchain.
func withoutCargo(t *testing.T) {
	t.Helper()
	old := findCargo
	findCargo = func() string { return "" }
	t.Cleanup(func() { findCargo = old })
}

func needCargo(t *testing.T) {
	t.Helper()
	if findCargo() == "" {
		t.Skip("needs cargo on the host")
	}
}

func needDocker(t *testing.T) {
	t.Helper()
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
}

func siteOf(t *testing.T, dir string, ep finding.Endpoint) *site {
	t.Helper()
	s, err := findSite(repo.Open(dir), ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The generated crate carries the rustls version Cargo.lock resolved and the
// provider feature the manifest selects, and nothing from the repository.
func TestExtractCrateMiniserve(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.Miniserve)
	ep := detect(t, dir)[0]
	x, err := planExtract(siteOf(t, dir, ep))
	if err != nil {
		t.Fatal(err)
	}
	if want := `rustls = { version = "=0.23.46", default-features = false, features = ["std", "tls12", "ring"] }`; !strings.Contains(x.manifest, want) {
		t.Errorf("manifest lacks %s:\n%s", want, x.manifest)
	}
	if x.pins["ring"] != "0.17.14" || x.pins["rustls-webpki"] != "0.103.17" {
		t.Errorf("pins %v: want the versions in Cargo.lock", x.pins)
	}
	if strings.Contains(x.mainRS, "kx_groups") || !strings.Contains(x.mainRS, "ServerConfig::builder()") {
		t.Errorf("a manifest endpoint uses the provider's default groups:\n%s", x.mainRS)
	}
	for _, crate := range []string{"miniserve", "actix"} {
		if strings.Contains(x.manifest+x.mainRS, crate) {
			t.Errorf("the extract must not depend on repository code (%s)", crate)
		}
	}

	// After the recipe, the same endpoint is built on aws-lc-rs.
	if _, err := (Stack{}).Fix(repo.Open(dir), ep, aligned(), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	x, err = planExtract(siteOf(t, dir, detect(t, dir)[0]))
	if err != nil {
		t.Fatal(err)
	}
	if want := `features = ["std", "tls12", "aws-lc-rs", "prefer-post-quantum"]`; !strings.Contains(x.manifest, want) {
		t.Errorf("manifest lacks %s:\n%s", want, x.manifest)
	}
	if _, pinned := x.pins["ring"]; pinned {
		t.Errorf("ring is not part of an aws-lc-rs build: %v", x.pins)
	}
}

// static-web-server reaches rustls through tokio-rustls' ring feature.
func TestExtractCrateStaticWebServer(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.StaticWebServer)
	ep := detect(t, dir)[0]
	x, err := planExtract(siteOf(t, dir, ep))
	if err != nil {
		t.Fatal(err)
	}
	if want := `rustls = { version = "=0.23.46", default-features = false, features = ["std", "tls12", "ring"] }`; !strings.Contains(x.manifest, want) {
		t.Errorf("manifest lacks %s:\n%s", want, x.manifest)
	}
}

func TestExtractCrateSynthetic(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"new/Cargo.toml":  "[package]\nname = \"new\"\n\n[dependencies.rustls]\nversion = \"0.23.46\"\nfeatures = [\"aws-lc-rs\", \"prefer-post-quantum\"]\n",
		"new/Cargo.lock":  "[[package]]\nname = \"rustls\"\nversion = \"0.23.46\"\n\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.19.0\"\n",
		"new/src/main.rs": "use rustls::crypto::{aws_lc_rs, CryptoProvider};\nfn cfg() -> rustls::ServerConfig {\n    let provider = CryptoProvider {\n        kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],\n        ..aws_lc_rs::default_provider()\n    };\n    todo!()\n}\n",
		// No lock file and an open requirement: the version is not settled.
		"open/Cargo.toml":  "[package]\nname = \"open\"\n\n[dependencies]\nrustls = { version = \"0.23\", features = [\"ring\"], default-features = false }\n",
		"open/src/main.rs": "fn cfg() -> rustls::ServerConfig { todo!() }\n",
		// rustls 0.21 has another API; the generated server is written for 0.23.
		"old/Cargo.toml":  "[package]\nname = \"old\"\n\n[dependencies]\nrustls = \"0.21.12\"\n",
		"old/src/main.rs": "fn cfg() -> rustls::ServerConfig { todo!() }\n",
		// Both providers in one build: ServerConfig::builder() has no default.
		"both/Cargo.toml":  "[package]\nname = \"both\"\n\n[dependencies]\nrustls = { version = \"0.23.46\", features = [\"ring\"] }\n",
		"both/src/main.rs": "fn cfg() -> rustls::ServerConfig { todo!() }\n",
	})
	by := map[string]finding.Endpoint{}
	for _, e := range detect(t, dir) {
		by[e.File] = e
	}
	kx, err := planExtract(siteOf(t, dir, by["new/src/main.rs"]))
	if err != nil {
		t.Fatal(err)
	}
	if want := "kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519, rustls::crypto::aws_lc_rs::kx_group::SECP256R1]"; !strings.Contains(kx.mainRS, want) {
		t.Errorf("main.rs lacks the endpoint's group list %s:\n%s", want, kx.mainRS)
	}
	if kx.pins["aws-lc-rs"] != "1.19.0" || !strings.Contains(kx.manifest, `"=0.23.46"`) {
		t.Errorf("pins %v manifest:\n%s", kx.pins, kx.manifest)
	}
	man, err := planExtract(siteOf(t, dir, by["new/Cargo.toml"]))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(man.mainRS, "kx_groups") || man.key() == kx.key() {
		t.Error("the manifest endpoint and the group list are different builds")
	}
	for file, want := range map[string]string{"open/Cargo.toml": "does not settle", "old/Cargo.toml": "0.23", "both/Cargo.toml": "ring and aws-lc-rs"} {
		_, err := planExtract(siteOf(t, dir, by[file]))
		var no *stack.ErrNoRig
		if !errors.As(err, &no) || !strings.Contains(no.Reason, want) {
			t.Errorf("%s: want no rig mentioning %q, got %v", file, want, err)
		}
	}
}

func TestParseVersion(t *testing.T) {
	lf := parseVersion("ring")("rustls 0.23.46 ring 0.17.14\n")
	if lf.StackVersion != "0.23.46" || lf.LibraryVersion != "0.17.14" {
		t.Errorf("%+v", lf)
	}
	lf = parseVersion("rustls")("rustls 0.23.46 aws-lc-rs 1.19.0 aws-lc-sys 0.47.0\n")
	if lf.StackVersion != "0.23.46" || lf.LibraryVersion != "0.23.46" {
		t.Errorf("%+v", lf)
	}
}

// Without cargo nothing can be built, so nothing is claimed: the outcome is
// unverified and the working copy is untouched.
func TestEngineLeavesMiniserveUnverifiedWithoutCargo(t *testing.T) {
	withoutCargo(t)
	dir := realrepo.Checkout(t, realrepo.Miniserve)
	before := read(t, dir, "Cargo.toml")
	ep := detect(t, dir)[0]
	_, err := Stack{}.Rig(repo.Open(dir), ep)
	var no *stack.ErrNoRig
	if !errors.As(err, &no) || !strings.Contains(no.Reason, "cargo") {
		t.Fatalf("want no rig naming cargo, got %v", err)
	}
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf, NoExternalClients: true}).Fix(context.Background(), dir, ep, policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Unverified || out.Diff != "" || !strings.Contains(out.Blocker, "cargo") || out.Before != nil {
		t.Fatalf("status %s diff %q blocker %q", out.Status, out.Diff, out.Blocker)
	}
	if read(t, dir, "Cargo.toml") != before {
		t.Error("an unverified endpoint must not be edited")
	}
}

// The rig says plainly what it is: a generated server built on the host.
func TestRigMiniserve(t *testing.T) {
	needCargo(t)
	dir := realrepo.Checkout(t, realrepo.Miniserve)
	rigs, err := Stack{}.Rig(repo.Open(dir), detect(t, dir)[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(rigs) != 1 {
		t.Fatalf("want one rig, got %d", len(rigs))
	}
	rig := rigs[0]
	if rig.Image != ExtractImage || rig.Build != nil || len(rig.Dirs) != 0 || rig.Port != 443 {
		t.Errorf("rig %+v", rig)
	}
	notes := strings.Join(rig.Notes, "\n")
	for _, w := range []string{"extract:", "built with cargo on the worker host", "not the repository's own binary", "rustls 0.23.46", "ring 0.17.14", "No code from the repository"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
	var bin bool
	for _, f := range rig.Files {
		if f.Container == "/pledge/server" {
			bin = len(f.Content) > 1000 && string(f.Content[:4]) == "\x7fELF" && f.Mode&0o111 != 0
		}
	}
	if !bin {
		t.Error("the rig must carry the built server as an executable file")
	}
}
