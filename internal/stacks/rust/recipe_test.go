package rust

import (
	"context"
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

// The engine asks for a rig before it lets a recipe run. A Rust endpoint has
// none, so the outcome is unverified and the working copy is untouched.
func TestEngineLeavesMiniserveUnverified(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.Miniserve)
	before := read(t, dir, "Cargo.toml")
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf, NoExternalClients: true}).Fix(context.Background(), dir, detect(t, dir)[0], policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Unverified || out.Diff != "" || !strings.Contains(out.Blocker, "crates.io") {
		t.Fatalf("status %s diff %q blocker %q", out.Status, out.Diff, out.Blocker)
	}
	if read(t, dir, "Cargo.toml") != before {
		t.Error("an unverified endpoint must not be edited")
	}
}

func TestSyntheticCases(t *testing.T) {
	dir := writeTree(t, map[string]string{
		// A feature that is not on by default selects ring: the default build
		// uses tokio-rustls' own default provider.
		"a/Cargo.toml": "[package]\nname = \"a\"\n\n[features]\ndefault = []\nlegacy = [\"tokio-rustls/ring\"]\n\n[dependencies]\ntokio-rustls = \"0.26\"\n",
		// Both providers in one default build.
		"b/Cargo.toml": "[package]\nname = \"b\"\n\n[dependencies]\nrustls = { version = \"0.23.30\", features = [\"ring\"] }\n",
		// aws-lc-rs with default features off: supported, not preferred.
		"c/Cargo.toml":            "[package]\nname = \"c\"\n\n[dependencies]\nrustls = { version = \"0.23.30\", default-features = false, features = [\"aws_lc_rs\", \"std\"] }\n",
		"c/src/lib.rs":            "pub fn c() -> rustls::ClientConfig { todo!() }\n#[cfg(test)]\nmod tests {\n    fn s() -> rustls::ServerConfig { todo!() }\n}\n",
		"c/src/kx.rs":             "fn p(groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {\n    CryptoProvider { kx_groups: groups, ..d() }\n}\nfn q() -> rustls::ClientConfig {\n    let mut p = d();\n    p.kx_groups = vec![\n        rustls::crypto::aws_lc_rs::kx_group::X25519,\n    ];\n    todo!()\n}\nstruct P { kx_groups: Vec<u8> }\n",
		"README.md":               "```toml\nrustls = { version = \"0.21\", features = [\"ring\"] }\n```\n",
		"x/examples/e/Cargo.toml": "[package]\nname = \"e\"\n\n[dependencies]\nrustls = \"0.21\"\n",
		// A workspace: the requirement lives in the root, members inherit.
		"w/Cargo.toml":   "[workspace]\nmembers = [\"m\"]\n\n[workspace.dependencies]\nrustls = { version = \"0.22\" }\n",
		"w/m/Cargo.toml": "[package]\nname = \"m\"\n\n[dependencies]\nrustls = { workspace = true }\n",
	})
	eps := detect(t, dir)
	want := []string{"a/Cargo.toml:9", "b/Cargo.toml:5", "c/Cargo.toml:5", "c/src/kx.rs:2", "c/src/kx.rs:6", "w/Cargo.toml:5"}
	if got := where(eps); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	at := func(loc string) finding.Endpoint {
		for _, e := range eps {
			if where([]finding.Endpoint{e})[0] == loc {
				return e
			}
		}
		t.Fatalf("no endpoint at %s", loc)
		return finding.Endpoint{}
	}
	fixErr := func(loc string) error {
		_, err := Stack{}.Fix(repo.Open(dir), at(loc), aligned(), stack.FixContext{})
		return err
	}

	a := at("a/Cargo.toml:9")
	if f := finding.Classify(a, aligned()); a.Attrs["provider"] != "aws-lc-rs" || !strings.Contains(a.Attrs["other_provider_features"], "legacy") || f.Status != finding.StatusUnverified {
		t.Errorf("a %+v", a)
	}
	if !strings.HasPrefix(a.Attrs["direction"], "undetermined") || a.Direction != "" {
		t.Errorf("a direction %q %v", a.Direction, a.Attrs)
	}

	b := at("b/Cargo.toml:5")
	if b.Attrs["provider"] != "ring and aws-lc-rs" || finding.Classify(b, aligned()).Status != finding.StatusUnverified {
		t.Errorf("b %+v", b)
	}
	if _, ok := fixErr("b/Cargo.toml:5").(*stack.Blocked); !ok {
		t.Errorf("b: want blocked")
	}

	c := at("c/Cargo.toml:5")
	if f := finding.Classify(c, aligned()); f.Code != finding.PQDisabled || c.Direction != finding.Outbound {
		t.Errorf("c %s %+v", f.Code, c)
	}
	if err := fixErr("c/Cargo.toml:5"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, dir, "c/Cargo.toml"), `features = ["aws_lc_rs", "std", "prefer-post-quantum"] }`) {
		t.Errorf("c not fixed:\n%s", read(t, dir, "c/Cargo.toml"))
	}
	if f := finding.Classify(detect(t, dir)[2], aligned()); f.Code != finding.Ready || f.Endpoint.File != "c/Cargo.toml" {
		t.Errorf("c after: %s", f.Code)
	}

	computed := at("c/src/kx.rs:2")
	if !computed.Templated || computed.GroupsSet || computed.GroupsRaw != "groups" {
		t.Errorf("computed %+v", computed)
	}
	if _, ok := fixErr("c/src/kx.rs:2").(*stack.Unresolved); !ok {
		t.Error("computed list: want unresolved")
	}
	pin := at("c/src/kx.rs:6")
	if f := finding.Classify(pin, aligned()); f.Code != finding.ClientPinned || pin.Direction != finding.Outbound {
		t.Errorf("client pin %s %+v", f.Code, pin)
	}
	if err := fixErr("c/src/kx.rs:6"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, dir, "c/src/kx.rs"), "vec![\n        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768, rustls::crypto::aws_lc_rs::kx_group::SECP384R1\n    ];") {
		t.Errorf("client list:\n%s", read(t, dir, "c/src/kx.rs"))
	}
	if _, err := (Stack{}).Rig(repo.Open(dir), pin); err == nil {
		t.Error("an outbound endpoint has no rig")
	}

	w := at("w/Cargo.toml:5")
	if f := finding.Classify(w, aligned()); f.Code != finding.LibTooOld || w.LibraryVersion != "0.22" {
		t.Errorf("w %s %+v", f.Code, w)
	}
}
