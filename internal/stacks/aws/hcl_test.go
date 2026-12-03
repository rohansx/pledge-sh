package aws

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pledge-dev/pledge/internal/realrepo"
)

func TestHCLParse(t *testing.T) {
	src := `# comment with { brace
locals {
  policy = "ELBSecurityPolicy-2016-08" // trailing
  tags = merge(
    { "Name" = "${var.prefix}-x-${local.suffix}" },
    var.common_tags
  )
  doc = <<-EOT
    } not a brace = "x"
  EOT
}
/* block
   comment } */
resource "aws_lb_listener" "https" {
  count    = var.a == "alb" ? 1 : 0
  protocol = "HTTPS"
  ssl_policy = var.policy
  default_action { type = "forward" }
  dynamic "x" {
    for_each = [1]
    content {
      y = "}"
    }
  }
}
`
	blocks, err := parseHCL([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 2 || blocks[0].Type != "locals" || len(blocks[0].Attrs) != 3 {
		t.Fatalf("%+v", blocks)
	}
	r := blocks[1]
	if r.Type != "resource" || len(r.Labels) != 2 || r.Labels[1] != "https" || r.Line != 14 || len(r.Attrs) != 3 || len(r.Blocks) != 2 {
		t.Fatalf("%+v", r)
	}
	a := r.attr("ssl_policy")
	if got := src[a.ExprStart:a.ExprEnd]; got != "var.policy" || a.Line != 17 {
		t.Fatalf("%q line %d", got, a.Line)
	}
	p := blocks[0].attr("policy")
	if v, ok := hclLiteral(src[p.ExprStart:p.ExprEnd]); !ok || v != "ELBSecurityPolicy-2016-08" {
		t.Fatalf("%q", src[p.ExprStart:p.ExprEnd])
	}
	if src[r.End-1] != '}' || r.End != len(src)-1 {
		t.Fatalf("block end %d of %d", r.End, len(src))
	}
	for expr, want := range map[string]string{`var.x`: "var x", `"${var.x}"`: "var x", `local.y-z`: "local y-z", `var.x.y`: "", `"${var.x}-a"`: "", `"${var.x}`: ""} {
		k, n, ok := hclRef(expr)
		if got := k + " " + n; (ok && got != want) || (!ok && want != "") {
			t.Errorf("%s: %q %v", expr, got, ok)
		}
	}
}

// Every Terraform file in the pinned real repositories parses.
func TestHCLParsesRealRepositories(t *testing.T) {
	for _, pin := range []realrepo.Pin{realrepo.TFEnterpriseHVD, realrepo.CloudposseALB} {
		dir := realrepo.Checkout(t, pin)
		n := 0
		filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && filepath.Ext(p) == ".tf" {
				data, _ := os.ReadFile(p)
				if _, err := parseHCL(data); err != nil {
					t.Errorf("%s: %v", p, err)
				}
				n++
			}
			return nil
		})
		if n < 5 {
			t.Errorf("%s: only %d .tf files", pin.Repo, n)
		}
	}
}
