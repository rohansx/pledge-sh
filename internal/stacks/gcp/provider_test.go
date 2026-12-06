package gcp

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

func TestConstraintAdmits(t *testing.T) {
	for _, c := range []struct {
		constraint string
		admits     bool
	}{
		{"~> 4.47.0", false},
		{"~> 4.8.0", false},
		{"4.47.0", false},
		{"= 7.33.0", false},
		{"7.34.0", true},
		{"8.9.0", true},
		{">= 4.0", true},
		{">= 4.0, < 7.0", false},
		{">= 4.0, < 7.34.0", false},
		{">= 4.0, <= 7.34.0", true},
		{"~> 7.0", true},
		{"~> 7.20.0", false},
		{"~> 7.34", true},
		{"~> 6", false},
		{"> 7.33.0", true},
		{"!= 7.34.0, ~> 7.34.0", true},
		{">= 5.0, < 8", true},
	} {
		got, ok := admits(c.constraint, TFProviderWithPQ)
		if !ok || got != c.admits {
			t.Errorf("admits(%q) = %v, %v; want %v", c.constraint, got, ok, c.admits)
		}
	}
	if _, ok := admits("~> banana", TFProviderWithPQ); ok {
		t.Error("an unparsable constraint must not be judged")
	}
}

// pi-delivery pins hashicorp/google "~> 4.47.0" (and 4.47.0 in its lock
// file). terraform validate, run on 5 December 2026, rejects the added
// argument there ("An argument named post_quantum_key_exchange is not
// expected here") and accepts it with provider 7.34.0 and not 7.33.0. So
// the edit is refused, naming the pin, instead of written.
func TestProviderPinBlocksTheEdit(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.PiDelivery)
	e := detect(t, dir)[0]
	before := read(t, dir, "main.tf")
	_, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{Baseline: baseline(false, "X25519")})
	var bl *stack.Blocked
	if !errors.As(err, &bl) {
		t.Fatalf("want blocked, got %v", err)
	}
	for _, want := range []string{`~> 4.47.0`, "main.tf:25", "7.34.0", "4.47.0", ".terraform.lock.hcl", "terraform validate"} {
		if !strings.Contains(bl.Reason, want) {
			t.Errorf("blocker lacks %q: %s", want, bl.Reason)
		}
	}
	if read(t, dir, "main.tf") != before {
		t.Error("a blocked fix wrote the file")
	}
}

// sigstore's fulcio module pins 8.9.0: the edit goes ahead and the note
// names the pin instead of saying it was not checked.
func TestProviderPinThatAdmitsIsNamed(t *testing.T) {
	files := map[string]string{
		"versions.tf": "terraform {\n  required_providers {\n    google = {\n      version = \"8.9.0\"\n      source  = \"hashicorp/google\"\n    }\n  }\n}\n",
		"lb.tf":       "resource \"google_compute_ssl_policy\" \"p\" {\n  name            = \"p\"\n  profile         = \"MODERN\"\n  min_tls_version = \"TLS_1_2\"\n}\n",
	}
	dir := writeTree(t, files)
	ch, err := (Stack{}).Fix(repo.Open(dir), named(t, dir, "google_compute_ssl_policy.p"), aligned, stack.FixContext{Baseline: baseline(false, "X25519")})
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(ch.Notes, " ")
	if !strings.Contains(notes, "`8.9.0` (versions.tf:4)") || strings.Contains(notes, "did not check") {
		t.Errorf("notes: %s", notes)
	}
	// A lock file behind the constraint: the edit is made, and the note says to upgrade.
	files["versions.tf"] = strings.Replace(files["versions.tf"], `"8.9.0"`, `">= 6.0"`, 1)
	files[".terraform.lock.hcl"] = "provider \"registry.terraform.io/hashicorp/google\" {\n  version     = \"6.50.0\"\n  constraints = \">= 6.0\"\n}\n"
	dir = writeTree(t, files)
	ch, err = (Stack{}).Fix(repo.Open(dir), named(t, dir, "google_compute_ssl_policy.p"), aligned, stack.FixContext{Baseline: baseline(false, "X25519")})
	if err != nil {
		t.Fatal(err)
	}
	if notes := strings.Join(ch.Notes, " "); !strings.Contains(notes, "6.50.0") || !strings.Contains(notes, "terraform init -upgrade") {
		t.Errorf("lock notes: %s", notes)
	}
}

// With Terraform and its registry reachable (PLEDGE_TERRAFORM=1), the
// recipe's output is run through terraform validate on provider 7.34.0.
func TestEditPassesTerraformValidate(t *testing.T) {
	if os.Getenv("PLEDGE_TERRAFORM") != "1" || exec.Command("docker", "image", "inspect", "hashicorp/terraform:1.14").Run() != nil {
		t.Skip("set PLEDGE_TERRAFORM=1 with hashicorp/terraform:1.14 pulled and registry.terraform.io reachable")
	}
	dir := writeTree(t, map[string]string{
		"versions.tf": "terraform {\n  required_providers {\n    google = { source = \"hashicorp/google\", version = \"7.34.0\" }\n  }\n}\n",
		"lb.tf": `variable "pq" {
  type    = string
  default = "DEFERRED"
}

resource "google_compute_ssl_policy" "deferred" {
  name                      = "deferred"
  profile                   = "RESTRICTED"
  min_tls_version           = "TLS_1_2"
  post_quantum_key_exchange = "DEFERRED" # keep until the appliance is replaced
}

resource "google_compute_region_ssl_policy" "by_variable" {
  name                      = "regional"
  region                    = "europe-west1"
  post_quantum_key_exchange = var.pq
}

resource "google_compute_ssl_policy" "unset" {
  name            = "unset"
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"
}
`,
	})
	for _, name := range []string{"google_compute_ssl_policy.deferred", "google_compute_region_ssl_policy.by_variable", "google_compute_ssl_policy.unset"} {
		if _, err := (Stack{}).Fix(repo.Open(dir), named(t, dir, name), aligned, stack.FixContext{Baseline: baseline(false, "X25519")}); err != nil {
			t.Fatal(err)
		}
	}
	tf := func(args ...string) string {
		cmd := exec.Command("docker", append([]string{"run", "--rm", "--network", "host", "-e", "HTTPS_PROXY=" + os.Getenv("HTTPS_PROXY"),
			"-e", "SSL_CERT_FILE=/ca.crt", "-v", "/root/.ccr/ca-bundle.crt:/ca.crt:ro", "-v", dir + ":/w", "-w", "/w", "hashicorp/terraform:1.14"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("terraform %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	tf("init", "-backend=false", "-input=false")
	if out := tf("validate", "-no-color"); !strings.Contains(out, "The configuration is valid") {
		t.Errorf("validate: %s", out)
	}
}

// horizon-sdv: the SSL policy's own module pins nothing, but modules/base
// calls it (source = "../sdv-ssl-policy") and pins hashicorp/google to
// 7.12.0, so the policy is planned with 7.12.0: blocked, naming the caller.
func TestCallerPinBlocksTheEdit(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.HorizonSDV)
	var e finding.Endpoint
	for _, x := range detect(t, dir) {
		if x.File == "terraform/modules/sdv-ssl-policy/main.tf" {
			e = x
		}
	}
	_, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{Baseline: baseline(false, "X25519")})
	var bl *stack.Blocked
	if !errors.As(err, &bl) {
		t.Fatalf("want blocked, got %v", err)
	}
	for _, want := range []string{"`7.12.0`", "terraform/modules/base/version.tf:21", "terraform/modules/base/main.tf:432", "7.34.0"} {
		if !strings.Contains(bl.Reason, want) {
			t.Errorf("blocker lacks %q: %s", want, bl.Reason)
		}
	}
}

// A caller whose pin admits 7.34.0 does not block, and a module called
// from nowhere is judged by its own pin alone.
func TestCallerPinThatAdmits(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"modules/policy/main.tf": "resource \"google_compute_ssl_policy\" \"p\" {\n  name    = \"p\"\n  profile = \"MODERN\"\n}\n",
		"root/main.tf":           "module \"policy\" {\n  source = \"../modules/policy\"\n}\n",
		"root/versions.tf":       "terraform {\n  required_providers {\n    google = {\n      source  = \"hashicorp/google\"\n      version = \">= 7.0\"\n    }\n  }\n}\n",
	})
	e := detect(t, dir)[0]
	if _, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{Baseline: baseline(false, "X25519")}); err != nil {
		t.Fatal(err)
	}
}
