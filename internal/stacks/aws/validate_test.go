package aws

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// The Terraform edit on a real module still passes terraform validate.
// Measured 5 December 2026 (Terraform 1.14, hashicorp/aws 5.100.0): validate
// also accepts "ELBSecurityPolicy-NOPE", so this proves the module still
// plans, not that the policy name exists. The name is checked against the
// AWS CDK enum (policies.go); only AWS itself can reject a wrong one.
func TestEditPassesTerraformValidate(t *testing.T) {
	if os.Getenv("PLEDGE_TERRAFORM") != "1" || exec.Command("docker", "image", "inspect", "hashicorp/terraform:1.14").Run() != nil {
		t.Skip("set PLEDGE_TERRAFORM=1 with hashicorp/terraform:1.14 pulled and registry.terraform.io reachable")
	}
	dir := realrepo.Checkout(t, realrepo.TFEnterpriseHVD)
	n := 0
	for _, e := range detect(t, dir) {
		if e.File != "load_balancer.tf" {
			continue
		}
		if _, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{Attempt: 1}); err != nil {
			t.Fatalf("%s: %v", e.Name, err)
		}
		n++
	}
	if n == 0 || !strings.Contains(read(t, dir, "load_balancer.tf"), RecommendedPQ) {
		t.Fatalf("no edit made (%d endpoints)", n)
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
