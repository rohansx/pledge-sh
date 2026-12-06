package aws

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// changed returns the lines that differ between two versions of a file, each
// prefixed with - or +, ignoring the unchanged lines before and after.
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

func describe(eps []finding.Endpoint) string {
	var sb strings.Builder
	for _, e := range eps {
		sb.WriteString(e.File + ":" + itoa(e.Line) + " " + e.Name + " " + e.Managed + "\n")
	}
	return sb.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

var aligned, _ = policy.ProfileKX(policy.Aligned)

// HashiCorp's Terraform Enterprise module: two ALB HTTPS listeners with the
// 2016 policy written out, and NLB TCP listeners that terminate no TLS.
func TestDetectTFEnterpriseHVD(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.TFEnterpriseHVD)
	eps := detect(t, dir)
	want := "load_balancer.tf:186 aws_lb_listener.alb_443 ELBSecurityPolicy-2016-08\n" +
		"load_balancer.tf:227 aws_lb_listener.alb_admin_console ELBSecurityPolicy-2016-08\n"
	if got := describe(eps); got != want {
		t.Fatalf("endpoints (no false positives expected):\n%s", got)
	}
	for _, e := range eps {
		f := finding.Classify(e, aligned)
		if f.Code != finding.ManagedPolicy || e.TLS13 || e.Stack != "aws-lb" || e.Direction != finding.Inbound {
			t.Errorf("%s: %s %+v", e.Name, f.Code, e)
		}
	}
}

// cloudposse/terraform-aws-alb reads the policy from a variable; the change
// belongs at the variable's default.
func TestDetectCloudposseALB(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.CloudposseALB)
	eps := detect(t, dir)
	if got, want := describe(eps), "variables.tf:108 aws_lb_listener.https ELBSecurityPolicy-TLS13-1-2-2021-06\n"; got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	e := eps[0]
	if !e.TLS13 || finding.Classify(e, aligned).Code != finding.ManagedPolicy {
		t.Errorf("%+v", e)
	}
	// The chain from the listener to the default is recorded.
	if len(e.Sources) != 2 || e.Sources[0].File != "main.tf" || e.Sources[0].Line != 250 || e.Sources[1].Via != "var.https_ssl_policy" {
		t.Errorf("sources: %+v", e.Sources)
	}
}

// widdix/aws-cf-templates: sixteen listeners across the templates, seven of
// them HTTPS.
func TestDetectWiddixCloudFormation(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.WiddixCFN)
	const p = " ELBSecurityPolicy-FS-1-2-Res-2019-08\n"
	want := "ecs/cluster-cost-optimized.yaml:574 HttpsListener" + p +
		"ecs/cluster.yaml:632 HttpsListener" + p +
		"ecs/service-dedicated-alb.yaml:415 HttpsListener" + p +
		"fargate/cluster.yaml:280 HttpsListener" + p +
		"fargate/service-dedicated-alb.yaml:621 HttpsListener" + p +
		"security/auth-proxy-ha-github-orga.yaml:394 LoadBalancerListener" + p +
		"wordpress/wordpress-ha-aurora.yaml:481 LoadBalancerListener" + p
	if got := describe(detect(t, dir)); got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
}

// A JSON template whose policy sits inside Fn::If.
func TestDetectXianbridalJSON(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.XianbridalCFN)
	if got, want := describe(detect(t, dir)), "cloud-formation/load-balancer.json:117 LoadBalancerListener443 ELBSecurityPolicy-2016-08\n"; got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
}

func TestFixRealRepositoriesExactDiffs(t *testing.T) {
	for _, c := range []struct {
		pin        realrepo.Pin
		name, file string
		want       string
	}{
		{realrepo.TFEnterpriseHVD, "aws_lb_listener.alb_443", "load_balancer.tf",
			"-  ssl_policy        = \"ELBSecurityPolicy-2016-08\"\n+  ssl_policy        = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n"},
		{realrepo.CloudposseALB, "aws_lb_listener.https", "variables.tf",
			"-  default     = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"\n+  default     = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n"},
		{realrepo.WiddixCFN, "LoadBalancerListener", "wordpress/wordpress-ha-aurora.yaml",
			"-      SslPolicy: 'ELBSecurityPolicy-FS-1-2-Res-2019-08'\n+      SslPolicy: 'ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09'\n"},
		{realrepo.XianbridalCFN, "LoadBalancerListener443", "cloud-formation/load-balancer.json",
			"-            \"ELBSecurityPolicy-2016-08\",\n+            \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\",\n"},
	} {
		dir := realrepo.Checkout(t, c.pin)
		var ep finding.Endpoint
		for _, e := range detect(t, dir) {
			if e.Name == c.name && e.File == c.file {
				ep = e
			}
		}
		before := read(t, dir, c.file)
		ch, err := Stack{}.Fix(repo.Open(dir), ep, aligned, stack.FixContext{Attempt: 1})
		if err != nil {
			t.Errorf("%s: %v", c.pin.Repo, err)
			continue
		}
		if got := changed(before, read(t, dir, c.file)); got != c.want {
			t.Errorf("%s: diff:\n%s", c.pin.Repo, got)
		}
		if len(ch.Files) != 1 || ch.Files[0] != c.file {
			t.Errorf("%s: files %v", c.pin.Repo, ch.Files)
		}
		// The limits of an AWS policy are stated, not glossed over.
		if notes := strings.Join(ch.Notes, " "); !strings.Contains(notes, "T4 and T5") || !strings.Contains(notes, "classical P-256 or X25519") || len(ch.Affected) != 0 {
			t.Errorf("%s: notes %v affected %v", c.pin.Repo, ch.Notes, ch.Affected)
		}
		// Afterwards the endpoint is expected to be ready and has nothing to change.
		var after finding.Endpoint
		for _, e := range detect(t, dir) {
			if e.ID == ep.ID {
				after = e
			}
		}
		if after.ID != ep.ID || after.Managed != "" || finding.Classify(after, aligned).Code != finding.Ready {
			t.Errorf("%s: after: %+v", c.pin.Repo, after)
		}
		var nc *stack.NoChange
		if _, err := (Stack{}).Fix(repo.Open(dir), after, aligned, stack.FixContext{Attempt: 1}); !errors.As(err, &nc) {
			t.Errorf("%s: second run: %v", c.pin.Repo, err)
		}
	}
}

const tfSynthetic = `variable "fips_policy" {
  default = "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"
}
variable "from_caller" {
  type = string
}
variable "nullable" {
  type    = string
  default = null
}
locals {
  proto  = "HTTPS"
  policy = var.fips_policy
}

resource "aws_lb_listener" "unset" {
  load_balancer_arn = aws_lb.a.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = var.cert
}

resource "aws_alb_listener" "legacy_name" {
  port       = "8443"
  protocol   = local.proto
  ssl_policy = "${local.policy}"
}

resource "aws_lb_listener" "nlb_tls" {
  protocol = "TLS"
  ssl_policy = var.nullable
}

resource "aws_lb_listener" "caller" {
  protocol   = var.lb_protocol
  ssl_policy = var.from_caller
}

resource "aws_lb_listener" "computed" {
  protocol   = "HTTPS"
  ssl_policy = var.strict ? "ELBSecurityPolicy-TLS13-1-3-2021-06" : "ELBSecurityPolicy-2016-08"
}

resource "aws_lb_listener" "ready" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}

resource "aws_lb_listener" "http" {
  port     = 80
  protocol = "HTTP"
}

resource "aws_lb_listener" "tcp" {
  protocol = "TCP"
}

resource "aws_lb_listener_rule" "not_a_listener" {
  listener_arn = aws_lb_listener.unset.arn
}

resource "aws_lb_target_group" "tg" {
  protocol = "HTTPS"
}
`

func TestTerraformSynthetic(t *testing.T) {
	files := map[string]string{
		"infra/lb.tf": tfSynthetic,
		// Not listeners: prose, another module's variable of the same name, generated state.
		"README.md":            "resource \"aws_lb_listener\" \"x\" {\n  protocol = \"HTTPS\"\n}\n",
		"other/variables.tf":   "variable \"from_caller\" {\n  default = \"ELBSecurityPolicy-2016-08\"\n}\n",
		".terraform/x/main.tf": "resource \"aws_lb_listener\" \"vendored\" {\n  protocol = \"HTTPS\"\n}\n",
	}
	dir := writeTree(t, files)
	got := map[string]finding.Endpoint{}
	for _, e := range detect(t, dir) {
		got[e.Name] = e
	}
	if len(got) != 6 {
		t.Fatalf("want 6 endpoints, got %d: %v", len(got), describe(detect(t, dir)))
	}
	code := func(name string) finding.Code { return finding.Classify(got[name], aligned).Code }

	// Unset on an HTTPS listener is itself the finding.
	if e := got["aws_lb_listener.unset"]; e.Managed != DefaultPolicy || e.Line != 16 || code(e.Name) != finding.ManagedPolicy || !strings.Contains(e.Attrs["policy_source"], "no policy is set") {
		t.Errorf("unset: %+v", e)
	}
	// local.policy -> var.fips_policy -> the default on line 2.
	if e := got["aws_alb_listener.legacy_name"]; e.Managed != "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04" || e.Line != 2 {
		t.Errorf("legacy: %+v", e)
	}
	if e := got["aws_lb_listener.nlb_tls"]; e.Managed != DefaultPolicy || e.Line != 9 {
		t.Errorf("null default: %+v", e)
	}
	for _, name := range []string{"aws_lb_listener.caller", "aws_lb_listener.computed"} {
		e := got[name]
		if !e.Templated || e.Managed != "" || e.Attrs["unresolved"] == "" {
			t.Errorf("%s: %+v", name, e)
		}
		_, err := Stack{}.Fix(repo.Open(dir), e, aligned, stack.FixContext{Attempt: 1})
		var un *stack.Unresolved
		if !errors.As(err, &un) {
			t.Errorf("%s: fix returned %v", name, err)
		}
	}
	if !strings.Contains(got["aws_lb_listener.caller"].Attrs["unresolved"], "has no default") {
		t.Errorf("caller: %q", got["aws_lb_listener.caller"].Attrs["unresolved"])
	}
	if code("aws_lb_listener.ready") != finding.Ready {
		t.Errorf("ready classified %s", code("aws_lb_listener.ready"))
	}

	fix := func(name string) string {
		t.Helper()
		d := writeTree(t, files)
		if _, err := (Stack{}).Fix(repo.Open(d), named(t, d, name), aligned, stack.FixContext{Attempt: 1}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := parseHCL([]byte(read(t, d, "infra/lb.tf"))); err != nil {
			t.Fatalf("%s: result does not parse: %v", name, err)
		}
		return changed(tfSynthetic, read(t, d, "infra/lb.tf"))
	}
	if got, want := fix("aws_lb_listener.unset"), "+  ssl_policy        = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n"; got != want {
		t.Errorf("unset diff:\n%s", got)
	}
	// A FIPS policy stays on the FIPS line.
	if got, want := fix("aws_alb_listener.legacy_name"), "-  default = \"ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04\"\n+  default = \"ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09\"\n"; got != want {
		t.Errorf("fips diff:\n%s", got)
	}
	if got, want := fix("aws_lb_listener.nlb_tls"), "-  default = null\n+  default = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n"; got != want {
		t.Errorf("null diff:\n%s", got)
	}
	d := writeTree(t, files)
	if _, err := (Stack{}).Fix(repo.Open(d), named(t, d, "aws_lb_listener.unset"), aligned, stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, d, "infra/lb.tf"), "  protocol          = \"HTTPS\"\n  ssl_policy        = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n  certificate_arn") {
		t.Error("ssl_policy was not added after the protocol line")
	}
}

const cfnYAML = `AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Policy:
    Type: String
    Default: ELBSecurityPolicy-TLS-1-2-2017-01
  NoDefault:
    Type: String
Resources:
  Unset:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      LoadBalancerArn: !Ref LB
      Port: 443
      Protocol: HTTPS
  FromParameter:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: TLS
      SslPolicy: !Ref Policy
  Conditional:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: !If [UseTLS, HTTPS, HTTP]
      SslPolicy: !If [UseTLS, "ELBSecurityPolicy-2016-08", !Ref "AWS::NoValue"]
  Deployed:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      SslPolicy: !Ref NoDefault
  Plain:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTP
  Rule:
    Type: AWS::ElasticLoadBalancingV2::ListenerRule
    Properties:
      Protocol: HTTPS
`

const cfnJSON = `{
  "Resources": {
    "Api": {
      "Type": "AWS::ElasticLoadBalancingV2::Listener",
      "Properties": {
        "Port": 443,
        "Protocol": "HTTPS"
      }
    }
  }
}
`

func TestCloudFormationSynthetic(t *testing.T) {
	files := map[string]string{
		"cfn/stack.yaml":            cfnYAML,
		"cfn/api.json":              cfnJSON,
		"cdk.out/api.template.json": cfnJSON,
		"docs/notes.yaml":           "example: AWS::ElasticLoadBalancingV2::Listener\n",
	}
	dir := writeTree(t, files)
	want := "cfn/api.json:5 Api ELBSecurityPolicy-2016-08\n" +
		"cfn/stack.yaml:24 Conditional ELBSecurityPolicy-2016-08\n" +
		"cfn/stack.yaml:29 Deployed \n" +
		"cfn/stack.yaml:5 FromParameter ELBSecurityPolicy-TLS-1-2-2017-01\n" +
		"cfn/stack.yaml:11 Unset ELBSecurityPolicy-2016-08\n"
	if got := describe(detect(t, dir)); got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	if e := named(t, dir, "Deployed"); !e.Templated || !strings.Contains(e.Attrs["unresolved"], "no Default") {
		t.Errorf("deployed: %+v", e)
	}
	fix := func(name, file, src string) string {
		t.Helper()
		d := writeTree(t, files)
		if _, err := (Stack{}).Fix(repo.Open(d), named(t, d, name), aligned, stack.FixContext{Attempt: 1}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := parseYAML([]byte(read(t, d, file))); err != nil {
			t.Fatalf("%s: result does not parse: %v", name, err)
		}
		return changed(src, read(t, d, file))
	}
	const pq = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
	if got, want := fix("Unset", "cfn/stack.yaml", cfnYAML), "+      SslPolicy: "+pq+"\n"; got != want {
		t.Errorf("unset diff:\n%s", got)
	}
	if got, want := fix("FromParameter", "cfn/stack.yaml", cfnYAML), "-    Default: ELBSecurityPolicy-TLS-1-2-2017-01\n+    Default: "+pq+"\n"; got != want {
		t.Errorf("parameter diff:\n%s", got)
	}
	if got, want := fix("Conditional", "cfn/stack.yaml", cfnYAML),
		"-      SslPolicy: !If [UseTLS, \"ELBSecurityPolicy-2016-08\", !Ref \"AWS::NoValue\"]\n+      SslPolicy: !If [UseTLS, \""+pq+"\", !Ref \"AWS::NoValue\"]\n"; got != want {
		t.Errorf("conditional diff:\n%s", got)
	}
	if got, want := fix("Api", "cfn/api.json", cfnJSON), "+        \"SslPolicy\": \""+pq+"\",\n"; got != want {
		t.Errorf("json diff:\n%s", got)
	}
}

// A module variable with no default is followed to the module block that
// calls it, and on to the root's terraform.tfvars. singhritesh85's ALB
// module gets var.ssl_policy[0] from Project-1/alb/main, whose
// terraform.tfvars lists six policies: element 0 is the one deployed.
func TestTerraformCallerAndTfvars(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.Singhritesh85DevOps)
	var e finding.Endpoint
	for _, x := range detect(t, dir) {
		if x.Name == "aws_lb_listener.alb_listener_front_end_HTTPS" {
			e = x
		}
	}
	if e.Managed != "ELBSecurityPolicy-2016-08" || e.Templated || e.File != "Project-1/alb/main/terraform.tfvars" || e.Line != 27 {
		t.Fatalf("%+v", e)
	}
	ch, err := Stack{}.Fix(repo.Open(dir), e, aligned, stack.FixContext{Attempt: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.Files) != 1 || ch.Files[0] != "Project-1/alb/main/terraform.tfvars" {
		t.Fatalf("files %v", ch.Files)
	}
	after := read(t, dir, "Project-1/alb/main/terraform.tfvars")
	if !strings.Contains(after, `ssl_policy = ["ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", "ELBSecurityPolicy-TLS-1-2-2017-01"`) {
		t.Errorf("tfvars after:\n%s", after)
	}

	// ayubfarahh: the root variable has no default and no tfvars sets it.
	dir = realrepo.Checkout(t, realrepo.AyubfarahhECS)
	for _, x := range detect(t, dir) {
		if x.Name == "aws_lb_listener.https" && (!x.Templated || !strings.Contains(x.Attrs["unresolved"], "terraform/main.tf")) {
			t.Errorf("ayubfarahh: %+v", x.Attrs)
		}
	}
}

// A caller's argument wins over the module's default, and a module called
// from two places is not guessed.
func TestTerraformCallerOverridesDefault(t *testing.T) {
	mod := "variable \"ssl_policy\" {\n  default = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"\n}\n\nresource \"aws_lb_listener\" \"https\" {\n  protocol   = \"HTTPS\"\n  ssl_policy = var.ssl_policy\n}\n"
	dir := writeTree(t, map[string]string{
		"modules/alb/main.tf": mod,
		"env/main.tf":         "module \"alb\" {\n  source     = \"../modules/alb\"\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n",
	})
	e := detect(t, dir)[0]
	if e.Managed != "ELBSecurityPolicy-2016-08" || e.File != "env/main.tf" || e.Line != 3 {
		t.Fatalf("override: %+v", e)
	}
	dir = writeTree(t, map[string]string{
		"modules/alb/main.tf": mod,
		"prod/main.tf":        "module \"alb\" {\n  source     = \"../modules/alb\"\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n",
		"dev/main.tf":         "module \"alb\" {\n  source = \"../modules/alb\"\n}\n",
	})
	e = detect(t, dir)[0]
	if !e.Templated || !strings.Contains(e.Attrs["unresolved"], "called from 2 modules") {
		t.Fatalf("two callers: %+v", e.Attrs)
	}
}

// CDK programs: SslPolicy members are read through the enum table, edited
// to the post-quantum member, and a listener already on one is left. A
// file that does not import elasticloadbalancingv2 is not read.
func TestCDKPrograms(t *testing.T) {
	ts := "import * as elbv2 from 'aws-cdk-lib/aws-elasticloadbalancingv2';\n\nexport class Web extends Stack {\n  constructor() {\n" +
		"    const https = alb.addListener('HttpsListener', {\n      port: 443,\n      certificates: [cert],\n      sslPolicy: elbv2.SslPolicy.RECOMMENDED_TLS,\n    });\n" +
		"    alb.addListener('Pq', { port: 8443, certificates: [cert], sslPolicy: elbv2.SslPolicy.TLS13_12_PQ });\n  }\n}\n"
	py := "from aws_cdk import aws_elasticloadbalancingv2 as elbv2\n\nlistener = alb.add_listener(\n    \"Web\",\n    port=443,\n    certificates=[cert],\n    ssl_policy=elbv2.SslPolicy.FORWARD_SECRECY_TLS12_RES,\n)\n"
	gosrc := "package main\n\nimport elb \"github.com/aws/aws-cdk-go/awscdk/v2/awselasticloadbalancingv2\"\n\nfunc f() {\n\tlb.AddListener(jsii.String(\"Tls\"), &elb.BaseApplicationListenerProps{\n\t\tSslPolicy: elb.SslPolicy_TLS12,\n\t})\n}\n"
	dir := writeTree(t, map[string]string{
		"lib/web.ts": ts, "app/stack.py": py, "go/main.go": gosrc,
		"other/policy.ts": "export const SslPolicy = { LEGACY: 1 };\nconst x = SslPolicy.LEGACY;\n",
	})
	r := repo.Open(dir)
	eps, err := Stack{}.Detect(r)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range eps {
		got = append(got, fmt.Sprintf("%s:%d %s %s %s", e.File, e.Line, e.Name, e.Attrs["policy"], e.Attrs["format"]))
	}
	want := []string{
		"app/stack.py:7 Web ELBSecurityPolicy-FS-1-2-Res-2019-08 cdk",
		"go/main.go:7 Tls ELBSecurityPolicy-TLS-1-2-2017-01 cdk",
		"lib/web.ts:8 HttpsListener ELBSecurityPolicy-TLS13-1-2-2021-06 cdk",
		"lib/web.ts:10 Pq ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 cdk",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("endpoints:\n%s", strings.Join(got, "\n"))
	}
	kx, _ := policy.ProfileKX(policy.Aligned)
	for _, e := range eps {
		_, err := Stack{}.Fix(r, e, kx, stack.FixContext{})
		var nc *stack.NoChange
		if e.Name == "Pq" {
			if !errors.As(err, &nc) {
				t.Errorf("Pq: want no change, got %v", err)
			}
		} else if err != nil {
			t.Errorf("%s: %v", e.Name, err)
		}
	}
	for file, want := range map[string]string{
		"lib/web.ts":   "sslPolicy: elbv2.SslPolicy.TLS13_12_RES_PQ,\n",
		"app/stack.py": "ssl_policy=elbv2.SslPolicy.TLS13_12_RES_PQ,\n",
		"go/main.go":   "SslPolicy: elb.SslPolicy_TLS13_12_RES_PQ,\n",
	} {
		if !strings.Contains(read(t, dir, file), want) {
			t.Errorf("%s:\n%s", file, read(t, dir, file))
		}
	}
	if !strings.Contains(read(t, dir, "lib/web.ts"), "elbv2.SslPolicy.TLS13_12_PQ }") {
		t.Error("the post-quantum listener was edited")
	}
}

// The post-quantum SslPolicy members first shipped in aws-cdk-lib 2.245.0
// (measured in the npm packages: absent from 2.244.0's enums.d.ts, present
// in 2.245.0's). A program pinned below it is blocked, naming the pin; a
// caret range that reaches it is edited, with a note to update the lock.
func TestCDKLibraryPin(t *testing.T) {
	ts := "import * as elbv2 from 'aws-cdk-lib/aws-elasticloadbalancingv2';\nalb.addListener('L', { port: 443, sslPolicy: elbv2.SslPolicy.RECOMMENDED_TLS });\n"
	kx, _ := policy.ProfileKX(policy.Aligned)
	for _, c := range []struct {
		manifest, file, content string
		blocked                 string
	}{
		{"exact npm", "package.json", `{"dependencies": {"aws-cdk-lib": "2.100.0", "constructs": "^10.0.0"}}`, "aws-cdk-lib 2.100.0"},
		{"caret npm", "package.json", `{"dependencies": {"aws-cdk-lib": "^2.150.0"}}`, ""},
		{"python pin", "requirements.txt", "aws-cdk-lib==2.200.1\nconstructs>=10.0.0\n", "aws-cdk-lib 2.200.1"},
		{"go module", "go.mod", "module x\n\nrequire github.com/aws/aws-cdk-go/awscdk/v2 v2.180.0\n", "aws-cdk-lib 2.180.0"},
		{"new enough", "package.json", `{"dependencies": {"aws-cdk-lib": "2.250.0"}}`, ""},
	} {
		dir := writeTree(t, map[string]string{"infra/lib/web.ts": ts, "infra/" + c.file: c.content})
		r := repo.Open(dir)
		eps := detect(t, dir)
		if len(eps) != 1 {
			t.Fatalf("%s: %+v", c.manifest, eps)
		}
		ch, err := Stack{}.Fix(r, eps[0], kx, stack.FixContext{})
		var bl *stack.Blocked
		switch {
		case c.blocked != "":
			if !errors.As(err, &bl) || !strings.Contains(bl.Reason, c.blocked) || !strings.Contains(bl.Reason, "2.245.0") {
				t.Errorf("%s: want a blocker naming %q and 2.245.0, got %v", c.manifest, c.blocked, err)
			}
		case err != nil:
			t.Errorf("%s: %v", c.manifest, err)
		case c.manifest == "caret npm" && !strings.Contains(strings.Join(ch.Notes, " "), "2.245.0"):
			t.Errorf("%s: notes %v", c.manifest, ch.Notes)
		}
	}
}

// A CDK listener serving HTTPS or TLS with no sslPolicy follows the app's
// feature flag @aws-cdk/aws-elasticloadbalancingv2:usePostQuantumTlsPolicy
// (aws-cdk-lib 2.245.0 and later): when it is on, CDK sets
// ELBSecurityPolicy-TLS13-1-2-PQ-2025-09. The fix turns the flag on in
// cdk.json; with the flag already on there is nothing to change; with no
// cdk.json the fix is blocked. A plain HTTP listener is not a site.
func TestCDKUnsetListenerFlag(t *testing.T) {
	ts := "import * as elbv2 from 'aws-cdk-lib/aws-elasticloadbalancingv2';\n\n" +
		"alb.addListener('Https', {\n  port: 443,\n  certificates: [cert],\n});\n" +
		"alb.addListener('Http', { port: 80, open: true });\n"
	cdkJSON := "{\n  \"app\": \"npx ts-node bin/app.ts\",\n  \"context\": {\n    \"@aws-cdk/core:checkSecretUsage\": true\n  }\n}\n"
	kx, _ := policy.ProfileKX(policy.Aligned)
	const flag = "\"@aws-cdk/aws-elasticloadbalancingv2:usePostQuantumTlsPolicy\": true"

	dir := writeTree(t, map[string]string{"infra/lib/web.ts": ts, "infra/cdk.json": cdkJSON, "infra/package.json": `{"dependencies": {"aws-cdk-lib": "2.250.0"}}`})
	r := repo.Open(dir)
	eps := detect(t, dir)
	if len(eps) != 1 || eps[0].Name != "Https" || eps[0].Line != 3 || eps[0].Attrs["policy"] != DefaultPolicy {
		t.Fatalf("%+v", eps)
	}
	ch, err := Stack{}.Fix(r, eps[0], kx, stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	got := read(t, dir, "infra/cdk.json")
	if !strings.Contains(got, "  \"context\": {\n    "+flag+",\n    \"@aws-cdk/core:checkSecretUsage\": true\n") || len(ch.Files) != 1 || ch.Files[0] != "infra/cdk.json" {
		t.Fatalf("cdk.json:\n%s\nfiles %v", got, ch.Files)
	}
	if read(t, dir, "infra/lib/web.ts") != ts {
		t.Fatal("the program was edited")
	}

	// The flag already on: the listener gets the post-quantum policy.
	eps = detect(t, dir)
	if len(eps) != 1 || eps[0].Attrs["policy"] != "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" {
		t.Fatalf("after: %+v", eps)
	}
	var nc *stack.NoChange
	if _, err := (Stack{}).Fix(r, eps[0], kx, stack.FixContext{}); !errors.As(err, &nc) {
		t.Fatalf("want no change, got %v", err)
	}

	// No cdk.json: nowhere to set the flag.
	dir = writeTree(t, map[string]string{"lib/web.ts": ts})
	eps = detect(t, dir)
	var bl *stack.Blocked
	if _, err := (Stack{}).Fix(repo.Open(dir), eps[0], kx, stack.FixContext{}); !errors.As(err, &bl) || !strings.Contains(bl.Reason, "cdk.json") {
		t.Fatalf("want a blocker naming cdk.json, got %v", err)
	}
}

// A plain HTTP listener that redirects to HTTPS mentions "HTTPS" only in
// its redirect action, not in its own arguments: not a TLS listener
// (datagovmy-ai's HttpRedirect was taken for one).
func TestCDKRedirectListenerIsNotTLS(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"lib/web.ts": "import * as elbv2 from 'aws-cdk-lib/aws-elasticloadbalancingv2';\n" +
			"alb.addListener('Redirect', { port: 80, defaultAction: elbv2.ListenerAction.redirect({ protocol: 'HTTPS', port: '443' }) });\n",
		"stacks/web.py": "from aws_cdk import aws_elasticloadbalancingv2 as elbv2\n" +
			"alb.add_listener(\"HttpRedirect\", port=80, default_action=elbv2.ListenerAction.redirect(protocol=\"HTTPS\", port=\"443\", permanent=True))\n",
	})
	if eps := detect(t, dir); len(eps) != 0 {
		t.Fatalf("%+v", eps)
	}
}
