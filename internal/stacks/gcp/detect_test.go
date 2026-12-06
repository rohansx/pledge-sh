package gcp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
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

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// changed returns the lines that differ between two versions of a file, each
// prefixed with - or +.
func changed(before, after string) string {
	b, a := strings.Split(before, "\n"), strings.Split(after, "\n")
	for len(b) > 0 && len(a) > 0 && b[0] == a[0] {
		b, a = b[1:], a[1:]
	}
	for len(b) > 0 && len(a) > 0 && b[len(b)-1] == a[len(a)-1] {
		b, a = b[:len(b)-1], a[:len(a)-1]
	}
	var sb strings.Builder
	for _, l := range b {
		sb.WriteString("-" + l + "\n")
	}
	for _, l := range a {
		sb.WriteString("+" + l + "\n")
	}
	return sb.String()
}

func detect(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}

func named(t *testing.T, dir, name string) finding.Endpoint {
	t.Helper()
	for _, e := range detect(t, dir) {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("no endpoint named %s", name)
	return finding.Endpoint{}
}

// describe lists file, line, name and the post-quantum setting as written
// ("-" when the file does not set it, "?" when it could not be traced).
func describe(eps []finding.Endpoint) string {
	var sb strings.Builder
	for _, e := range eps {
		pq := e.Attrs["pq"]
		switch {
		case e.Attrs["unresolved"] != "":
			pq = "?"
		case pq == "":
			pq = "-"
		}
		fmt.Fprintf(&sb, "%s:%d %s %s\n", e.File, e.Line, e.Name, pq)
	}
	return sb.String()
}

var aligned, _ = policy.ProfileKX(policy.Aligned)

func classify(e finding.Endpoint) finding.Finding {
	return finding.ClassifyAny(e, policy.Default(), aligned)
}

// baseline builds the report a staging probe would return.
func baseline(t1 bool, observed string) *harness.Report {
	return &harness.Report{Tests: []harness.Test{{ID: "T1", Pass: t1, Observed: observed}}}
}

// sigstore's modules: five SSL policies that switch the hybrid on, and two
// target HTTPS proxies whose policy is defined in another module.
func TestDetectSigstore(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.SigstoreTerraformModules)
	eps := detect(t, dir)
	want := "gcp/modules/dex/network.tf:120 google_compute_ssl_policy.ssl_policy ENABLED\n" +
		"gcp/modules/fulcio/global/network.tf:149 google_compute_ssl_policy.ssl_policy ENABLED\n" +
		"gcp/modules/tiles_tlog/global/network.tf:220 google_compute_target_https_proxy.lb_proxy ?\n" +
		"gcp/modules/tiles_tlog/network.tf:314 google_compute_target_https_proxy.lb_proxy ?\n" +
		"gcp/modules/tiles_tlog/shared/network.tf:195 google_compute_ssl_policy.ssl_policy ENABLED\n" +
		"gcp/modules/timestamp/global/network.tf:152 google_compute_ssl_policy.ssl_policy ENABLED\n" +
		"gcp/modules/tuf/cdn/main.tf:129 google_compute_ssl_policy.ssl_policy ENABLED\n"
	if got := describe(eps); got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	ids := map[string]bool{}
	for _, e := range eps {
		ids[e.ID] = true
		f := classify(e)
		if e.Stack != "gcp-lb" || e.Layer != "tls" || e.Direction != finding.Inbound || e.Managed != "" {
			t.Errorf("%s: %+v", e.Name, e)
		}
		// Nothing here is called ready: the claim rests on documentation.
		if f.Status != finding.StatusUnverified || !strings.Contains(f.Message, "not tested this against Google Cloud") {
			t.Errorf("%s %s: %s %s: %s", e.File, e.Name, f.Code, f.Status, f.Message)
		}
	}
	if len(ids) != len(eps) {
		t.Error("endpoint IDs collide")
	}
	// The proxy that reads the policy is recorded with it.
	fulcio := eps[1]
	if fulcio.Attrs["used_by"] != "google_compute_target_https_proxy.lb_proxy" || classify(fulcio).Code != finding.Ready ||
		!strings.Contains(classify(fulcio).Message, "ENABLED") {
		t.Errorf("%+v\n%s", fulcio, classify(fulcio).Message)
	}
	// A policy defined in another module is said to be out of reach.
	far := eps[2]
	f := classify(far)
	if !far.Templated || far.GroupsRaw != "module.shared.ssl_policy_id" || f.Code != finding.ManagedPolicy ||
		!strings.Contains(f.Message, "module.shared.ssl_policy_id") {
		t.Errorf("%+v\n%s", far, f.Message)
	}
	var un *stack.Unresolved
	if _, err := (Stack{}).Fix(repo.Open(dir), far, aligned, stack.FixContext{}); !errors.As(err, &un) {
		t.Errorf("fix of an untraced policy: %v", err)
	}
}

// pi-delivery: one policy with no post-quantum setting, so the documented
// default applies. Nothing is proposed unless a measurement calls for it.
func TestDetectAndFixPiDelivery(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.PiDelivery)
	eps := detect(t, dir)
	if got, want := describe(eps), "main.tf:333 google_compute_ssl_policy.ssl_policy -\n"; got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	e := eps[0]
	f := classify(e)
	if f.Code != finding.Ready || f.Status != finding.StatusUnverified || e.MinTLS != "1.2" || !e.TLS13 ||
		e.Attrs["profile"] != "MODERN" || e.Attrs["used_by"] != "google_compute_target_https_proxy.api" {
		t.Fatalf("%s %s %+v", f.Code, f.Status, e)
	}
	for _, want := range []string{"before October 2026", "allows it afterward", "not tested this against Google Cloud"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("message lacks %q: %s", want, f.Message)
		}
	}
	before := read(t, dir, "main.tf")
	r := repo.Open(dir)

	// No measurement: nothing to change.
	var nc *stack.NoChange
	if _, err := (Stack{}).Fix(r, e, aligned, stack.FixContext{}); !errors.As(err, &nc) {
		t.Fatalf("without a baseline: %v", err)
	}
	// The staging endpoint negotiated the hybrid: no setting can do more.
	var bl *stack.Blocked
	if _, err := (Stack{}).Fix(r, e, aligned, stack.FixContext{Baseline: baseline(true, "X25519MLKEM768")}); !errors.As(err, &bl) ||
		!strings.Contains(bl.Reason, "classical") {
		t.Fatalf("hybrid already negotiated: %v", err)
	}
	if read(t, dir, "main.tf") != before {
		t.Fatal("a refused fix changed the file")
	}
	// The staging endpoint negotiated X25519, but the module pins google
	// ~> 4.47.0, which has no post_quantum_key_exchange argument: blocked.
	if _, err := (Stack{}).Fix(r, e, aligned, stack.FixContext{Baseline: baseline(false, "X25519")}); !errors.As(err, &bl) ||
		!strings.Contains(bl.Reason, "~> 4.47.0") || !strings.Contains(bl.Reason, "7.34.0") {
		t.Fatalf("pinned provider: %v", err)
	}
	if read(t, dir, "main.tf") != before {
		t.Fatal("a blocked fix changed the file")
	}
	// With the pin raised, the documented switch is set.
	raised := strings.Replace(before, `version = "~> 4.47.0"`, `version = ">= 7.34.0"`, 1)
	if raised == before {
		t.Fatal("pin not found")
	}
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(raised), 0o644); err != nil {
		t.Fatal(err)
	}
	before = raised
	ch, err := (Stack{}).Fix(r, e, aligned, stack.FixContext{Baseline: baseline(false, "X25519")})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := changed(before, read(t, dir, "main.tf")), "+  post_quantum_key_exchange = \"ENABLED\"\n"; got != want {
		t.Fatalf("edit:\n%s", got)
	}
	if !strings.Contains(read(t, dir, "main.tf"), "  min_tls_version = \"TLS_1_2\"\n  post_quantum_key_exchange = \"ENABLED\"\n}") {
		t.Errorf("the line was not added after min_tls_version:\n%s", changed(before, read(t, dir, "main.tf")))
	}
	notes := strings.Join(ch.Notes, " ")
	for _, want := range []string{TFProviderWithPQ, "T4 and T5", "not tested"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q: %s", want, notes)
		}
	}
	// The endpoint keeps its identity and now reads ENABLED.
	after := named(t, dir, e.Name)
	if after.ID != e.ID || after.Attrs["pq"] != Enabled || after.Line != 337 {
		t.Errorf("after: %+v", after)
	}
}

// katago-server creates its policy with gcloud in a script.
func TestDetectAndFixKatagoScript(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.KatagoServer)
	eps := detect(t, dir)
	if got, want := describe(eps), "kubernetes/create_ssl_policy.sh:3 gcloud ssl-policy katago-ssl-policy-modern -\n"; got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	e := eps[0]
	if e.Attrs["format"] != "gcloud" || e.Attrs["profile"] != "MODERN" || e.MinTLS != "1.2" || classify(e).Status != finding.StatusUnverified {
		t.Fatalf("%+v", e)
	}
	before := read(t, dir, e.File)
	if _, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{Baseline: baseline(false, "X25519")}); err != nil {
		t.Fatal(err)
	}
	want := "-gcloud compute ssl-policies create katago-ssl-policy-modern \\\n" +
		"+gcloud compute ssl-policies create katago-ssl-policy-modern --post-quantum-key-exchange=ENABLED \\\n"
	if got := changed(before, read(t, dir, e.File)); got != want {
		t.Fatalf("edit:\n%s", got)
	}
	if after := named(t, dir, e.Name); after.ID != e.ID || after.Attrs["pq"] != Enabled {
		t.Errorf("after: %+v", after)
	}
}

// The public sector toolkit declares its policy as a Config Connector
// resource, which has no post-quantum field: found, never edited.
func TestDetectPubsecConfigConnector(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.PubsecDeclarativeToolkit)
	eps := detect(t, dir)
	const file = "examples/landing-zone-v2/configconnector/tier3/ssl-policies/ssl-policy-tls-1.2.yaml"
	if got, want := describe(eps), file+":21 ComputeSSLPolicy tls-1-2-computesslpolicy -\n"; got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	e := eps[0]
	if e.Attrs["format"] != "config-connector" || e.Attrs["profile"] != "CUSTOM" || e.MinTLS != "1.2" {
		t.Fatalf("%+v", e)
	}
	before := read(t, dir, file)
	var bl *stack.Blocked
	if _, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{Baseline: baseline(false, "X25519")}); !errors.As(err, &bl) ||
		!strings.Contains(bl.Reason, "Config Connector") {
		t.Fatalf("fix: %v", err)
	}
	if read(t, dir, file) != before {
		t.Fatal("a blocked fix changed the file")
	}
}

const tfSeeded = `variable "pq" {
  type    = string
  default = "DEFERRED"
}

variable "from_caller" {
  type = string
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

resource "google_compute_ssl_policy" "passed_in" {
  name                      = "passed-in"
  post_quantum_key_exchange = var.from_caller
}

resource "google_compute_target_https_proxy" "with_policy" {
  name       = "a"
  url_map    = google_compute_url_map.m.id
  ssl_policy = google_compute_ssl_policy.deferred.self_link
}

resource "google_compute_target_ssl_proxy" "no_policy" {
  name            = "b"
  backend_service = google_compute_backend_service.b.id
}

resource "google_compute_region_target_https_proxy" "by_name" {
  name       = "c"
  url_map    = google_compute_region_url_map.m.id
  ssl_policy = "projects/p/regions/europe-west1/sslPolicies/made-by-hand"
}

resource "google_compute_target_http_proxy" "plain" {
  name    = "d"
  url_map = google_compute_url_map.m.id
}
`

func TestDetectSeededTerraform(t *testing.T) {
	dir := writeTree(t, map[string]string{"lb.tf": tfSeeded})
	eps := detect(t, dir)
	want := "lb.tf:3 google_compute_region_ssl_policy.by_variable DEFERRED\n" +
		"lb.tf:14 google_compute_ssl_policy.deferred DEFERRED\n" +
		"lb.tf:25 google_compute_ssl_policy.passed_in ?\n" +
		"lb.tf:34 google_compute_target_ssl_proxy.no_policy -\n" +
		"lb.tf:42 google_compute_region_target_https_proxy.by_name ?\n"
	if got := describe(eps); got != want {
		t.Fatalf("endpoints (the plain HTTP proxy is not one):\n%s", got)
	}
	def := eps[1]
	f := classify(def)
	if f.Code != finding.PQDisabled || f.Status != finding.StatusFixable || !strings.Contains(f.Message, "October 2027") || def.PQDisabled == "" {
		t.Errorf("deferred: %s %s %s", f.Code, f.Status, f.Message)
	}
	np := eps[3]
	if f := classify(np); f.Code != finding.Ready || f.Status != finding.StatusUnverified || !strings.Contains(f.Message, "no SSL policy") {
		t.Errorf("no policy: %s %s %s", f.Code, f.Status, f.Message)
	}
	// A proxy with no policy has nowhere to write the setting.
	var bl *stack.Blocked
	if _, err := (Stack{}).Fix(repo.Open(dir), np, aligned, stack.FixContext{Baseline: baseline(false, "X25519")}); !errors.As(err, &bl) {
		t.Errorf("no policy: %v", err)
	}
	if f := classify(eps[4]); f.Code != finding.ManagedPolicy || f.Status != finding.StatusUnverified {
		t.Errorf("policy named by URL: %s %s", f.Code, f.Status)
	}
}

// DEFERRED is replaced where it is written: in the resource, or at the
// variable's default. Comments and alignment stay.
func TestFixDeferred(t *testing.T) {
	dir := writeTree(t, map[string]string{"lb.tf": tfSeeded})
	r := repo.Open(dir)
	ch, err := (Stack{}).Fix(r, named(t, dir, "google_compute_ssl_policy.deferred"), aligned, stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	want := "-  post_quantum_key_exchange = \"DEFERRED\" # keep until the appliance is replaced\n" +
		"+  post_quantum_key_exchange = \"ENABLED\" # keep until the appliance is replaced\n"
	if got := changed(tfSeeded, read(t, dir, "lb.tf")); got != want {
		t.Fatalf("edit:\n%s", got)
	}
	if len(ch.Files) != 1 || ch.Files[0] != "lb.tf" || !strings.Contains(ch.Summary, "ENABLED") {
		t.Errorf("%+v", ch)
	}
	// Idempotent: a second run has nothing to do.
	var nc *stack.NoChange
	if _, err := (Stack{}).Fix(r, named(t, dir, "google_compute_ssl_policy.deferred"), aligned, stack.FixContext{}); !errors.As(err, &nc) {
		t.Errorf("second run: %v", err)
	}

	dir = writeTree(t, map[string]string{"lb.tf": tfSeeded})
	ch, err = (Stack{}).Fix(repo.Open(dir), named(t, dir, "google_compute_region_ssl_policy.by_variable"), aligned, stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := changed(tfSeeded, read(t, dir, "lb.tf")), "-  default = \"DEFERRED\"\n+  default = \"ENABLED\"\n"; got != want {
		t.Fatalf("edit:\n%s", got)
	}
	if !strings.Contains(strings.Join(ch.Steps, " "), "var.pq") {
		t.Errorf("steps: %v", ch.Steps)
	}
}

const shSeeded = `#!/bin/sh
set -e
# gcloud compute ssl-policies create commented-out --profile MODERN
echo "gcloud compute ssl-policies create echoed"
gcloud compute ssl-policies create edge --profile MODERN --min-tls-version 1.2 \
  --post-quantum-key-exchange DEFERRED --global
gcloud beta compute ssl-policies create "$NAME" --profile=RESTRICTED; gcloud compute ssl-policies list
gcloud compute ssl-policies update edge --post-quantum-key-exchange="$PQ"
gcloud compute ssl-policies update edge --min-tls-version=1.2
`

func TestGcloudScripts(t *testing.T) {
	dir := writeTree(t, map[string]string{"deploy/lb.sh": shSeeded})
	eps := detect(t, dir)
	want := "deploy/lb.sh:6 gcloud ssl-policy edge DEFERRED\n" +
		"deploy/lb.sh:7 gcloud ssl-policy $NAME -\n" +
		"deploy/lb.sh:8 gcloud ssl-policy edge ?\n"
	if got := describe(eps); got != want {
		t.Fatalf("endpoints (comments, strings and an update that leaves the setting alone are not endpoints):\n%s", got)
	}
	if eps[0].ID == eps[2].ID {
		t.Error("create and update of one policy share an ID")
	}
	if f := classify(eps[0]); f.Code != finding.PQDisabled {
		t.Errorf("%s", f.Code)
	}
	if _, err := (Stack{}).Fix(repo.Open(dir), eps[0], aligned, stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	if got, want := changed(shSeeded, read(t, dir, "deploy/lb.sh")), "-  --post-quantum-key-exchange DEFERRED --global\n+  --post-quantum-key-exchange ENABLED --global\n"; got != want {
		t.Fatalf("edit:\n%s", got)
	}
}

// Staging: the only rig is the endpoint the policy file nominates.
func TestRig(t *testing.T) {
	dir := writeTree(t, map[string]string{"lb.tf": tfSeeded})
	e := named(t, dir, "google_compute_ssl_policy.deferred")
	var no *stack.ErrNoRig
	if _, err := (Stack{}).Rig(repo.Open(dir), e); !errors.As(err, &no) || !strings.Contains(no.Reason, "staging:") || !strings.Contains(no.Reason, "lb.tf") {
		t.Fatalf("no staging: %v", err)
	}
	e.Attrs["staging"], e.Attrs["staging_server_name"] = "lb.example.test:443", "lb.example.test"
	rigs, err := (Stack{}).Rig(repo.Open(dir), e)
	if err != nil || len(rigs) != 1 || rigs[0].Staging != "lb.example.test:443" || !strings.HasPrefix(rigs[0].Notes[0], "staging:") {
		t.Fatalf("%v %+v", err, rigs)
	}
}

// A post-quantum setting passed in by the calling module is read there,
// not from the module's default.
func TestCallerSetsPQ(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"modules/lb/main.tf": "variable \"pq\" {\n  default = \"ENABLED\"\n}\n\nresource \"google_compute_ssl_policy\" \"p\" {\n  name                      = \"p\"\n  profile                   = \"MODERN\"\n  post_quantum_key_exchange = var.pq\n}\n",
		"env/main.tf":        "module \"lb\" {\n  source = \"../modules/lb\"\n  pq     = \"DEFERRED\"\n}\n",
	})
	e := detect(t, dir)[0]
	if e.File != "env/main.tf" || e.Line != 3 || !strings.Contains(e.GroupsRaw+e.PQDisabled+e.Attrs["pq"], "DEFERRED") {
		t.Fatalf("%+v", e)
	}
}
