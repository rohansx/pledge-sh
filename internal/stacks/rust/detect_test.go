package rust

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func detect(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}

func where(eps []finding.Endpoint) []string {
	var out []string
	for _, e := range eps {
		out = append(out, e.File+":"+strconv.Itoa(e.Line))
	}
	sort.Strings(out)
	return out
}

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func changed(before, after string) []string {
	a, b := strings.Split(before, "\n"), strings.Split(after, "\n")
	var out []string
	for i := 0; i < len(a) || i < len(b); i++ {
		switch {
		case i >= len(a):
			out = append(out, "+"+strings.TrimSpace(b[i]))
		case i >= len(b):
			out = append(out, "-"+strings.TrimSpace(a[i]))
		case a[i] != b[i]:
			out = append(out, "-"+strings.TrimSpace(a[i]), "+"+strings.TrimSpace(b[i]))
		}
	}
	return out
}

func aligned() policy.KX {
	kx, _ := policy.ProfileKX(policy.Aligned)
	return kx
}

// miniserve builds rustls 0.23 on the ring provider, which has no ML-KEM.
func TestDetectMiniserve(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.Miniserve)
	eps := detect(t, dir)
	if len(eps) != 1 {
		t.Fatalf("want exactly 1 endpoint, got %v", where(eps))
	}
	e := eps[0]
	if e.File != "Cargo.toml" || e.Line != 51 || e.TLSLibrary != "ring" || e.LibraryVersion != "0.17.14" {
		t.Fatalf("%+v", e)
	}
	if e.Attrs["provider"] != "ring" || e.Attrs["rustls"] != "0.23.46" || e.Direction != finding.Inbound {
		t.Errorf("attrs %v direction %q", e.Attrs, e.Direction)
	}
	f := finding.Classify(e, aligned())
	if f.Code != finding.LibTooOld || !strings.Contains(f.Message, "ring 0.17.14 has no ML-KEM") {
		t.Errorf("classified %s: %s", f.Code, f.Message)
	}
	if _, err := (Stack{}).Rig(repo.Open(dir), e); err == nil {
		t.Error("a Rust endpoint cannot be built in the sandbox; Rig must say so")
	} else if _, ok := err.(*stack.ErrNoRig); !ok {
		t.Errorf("rig: %v", err)
	}
}

func TestRecipeMiniserve(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.Miniserve)
	before := read(t, dir, "Cargo.toml")
	ch, err := Stack{}.Fix(repo.Open(dir), detect(t, dir)[0], aligned(), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`-rustls = { version = "0.23", features = ["ring"], optional = true, default-features = false }`,
		`+rustls = { version = "0.23", features = ["aws-lc-rs", "prefer-post-quantum"], optional = true, default-features = false }`}
	if got := changed(before, read(t, dir, "Cargo.toml")); !reflect.DeepEqual(got, want) {
		t.Fatalf("diff %q", got)
	}
	notes := strings.Join(ch.Notes, "\n")
	for _, w := range []string{"not verified", "Cargo.lock"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
	after := detect(t, dir)
	if len(after) != 1 || after[0].ID != detect(t, realrepo.Checkout(t, realrepo.Miniserve))[0].ID || after[0].Attrs["provider"] != "aws-lc-rs" || after[0].TLSLibrary != "rustls" {
		t.Errorf("after %+v", after)
	}
	if c := finding.Classify(after[0], aligned()).Code; c != finding.Ready {
		t.Errorf("after classified %s", c)
	}
}

// static-web-server picks ring through its own default feature and already
// offers an aws-lc-rs build: which one ships is the project's decision.
func TestDetectStaticWebServer(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.StaticWebServer)
	eps := detect(t, dir)
	if len(eps) != 1 {
		t.Fatalf("want exactly 1 endpoint, got %v", where(eps))
	}
	e := eps[0]
	if e.File != "Cargo.toml" || e.Line != 52 || e.Attrs["provider"] != "ring" || e.Attrs["provider_feature"] != "tls-ring" || e.TLSLibrary != "ring" {
		t.Fatalf("%+v", e)
	}
	_, err := Stack{}.Fix(repo.Open(dir), e, aligned(), stack.FixContext{})
	b, ok := err.(*stack.Blocked)
	if !ok || !strings.Contains(b.Reason, "tls-ring") || !strings.Contains(b.Reason, "tls-fips") {
		t.Fatalf("want a blocker naming both features, got %v", err)
	}
}

func TestDetectSynthetic(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"old/Cargo.toml":  "[package]\nname = \"old\"\n\n[dependencies]\n# rustls = { version = \"0.23\", features = [\"ring\"] }\nrustls = \"0.21\"\n",
		"new/Cargo.toml":  "[package]\nname = \"new\"\n\n[dependencies.rustls]\nversion = \"0.23.20\"\nfeatures = [\"aws-lc-rs\", \"prefer-post-quantum\"]\n",
		"new/Cargo.lock":  "[[package]]\nname = \"rustls\"\nversion = \"0.23.20\"\n",
		"nat/Cargo.toml":  "[package]\nname = \"nat\"\n\n[dependencies]\nnative-tls = \"0.2\"\n",
		"dev/Cargo.toml":  "[package]\nname = \"dev\"\n\n[dev-dependencies]\nrustls = { version = \"0.23\", features = [\"ring\"] }\n",
		"new/src/main.rs": "// kx_groups: vec![X25519]\nuse rustls::crypto::{aws_lc_rs, CryptoProvider};\nfn cfg() -> rustls::ServerConfig {\n    let s = \"kx_groups: vec![X25519]\";\n    let provider = CryptoProvider {\n        kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],\n        ..aws_lc_rs::default_provider()\n    };\n    todo!()\n}\n",
		"new/tests/it.rs": "fn t() { let p = CryptoProvider { kx_groups: vec![X25519], ..d() }; }\n",
	})
	eps := detect(t, dir)
	want := []string{"nat/Cargo.toml:5", "new/Cargo.toml:6", "new/src/main.rs:6", "old/Cargo.toml:6"}
	if got := where(eps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	by := map[string]finding.Endpoint{}
	for _, e := range eps {
		by[e.File] = e
	}
	if e := by["old/Cargo.toml"]; e.TLSLibrary != "rustls" || e.LibraryVersion != "0.21" || finding.Classify(e, aligned()).Code != finding.LibTooOld {
		t.Errorf("old %+v", e)
	}
	if e := by["new/Cargo.toml"]; e.LibraryVersion != "0.23.20" || e.Attrs["provider"] != "aws-lc-rs" || e.Attrs["prefer_post_quantum"] != "true" {
		t.Errorf("new %+v", e)
	}
	if e := by["nat/Cargo.toml"]; e.TLSLibrary != "OpenSSL" || e.Attrs["backend"] != "native-tls" {
		t.Errorf("native %+v", e)
	}
	kx := by["new/src/main.rs"]
	if !reflect.DeepEqual(kx.Groups, []string{"X25519", "P-256"}) || kx.Direction != finding.Inbound || finding.Classify(kx, aligned()).Code != finding.LibTooOld {
		t.Errorf("kx_groups %+v", kx)
	}
	// rustls 0.21 cannot be fixed by a manifest edit; 0.23.20 can be bumped.
	if _, err := (Stack{}).Fix(repo.Open(dir), by["old/Cargo.toml"], aligned(), stack.FixContext{}); err == nil {
		t.Error("want blocked for rustls 0.21")
	} else if b, ok := err.(*stack.Blocked); !ok || !strings.Contains(b.Reason, "0.21") {
		t.Errorf("old: %v", err)
	}
	if _, err := (Stack{}).Fix(repo.Open(dir), by["new/Cargo.toml"], aligned(), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, dir, "new/Cargo.toml"), "version = \"0.23.27\"\n") {
		t.Errorf("version not raised:\n%s", read(t, dir, "new/Cargo.toml"))
	}
	before := read(t, dir, "new/src/main.rs")
	if _, err := (Stack{}).Fix(repo.Open(dir), kx, aligned(), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	wantDiff := []string{"-kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],", "+kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::SECP384R1],"}
	if got := changed(before, read(t, dir, "new/src/main.rs")); !reflect.DeepEqual(got, wantDiff) {
		t.Errorf("diff %q", got)
	}
}
