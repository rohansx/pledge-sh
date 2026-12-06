package tfhcl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/repo"
)

const sample = `variable "v" {
  default = "from-default"
}

locals {
  l = var.v
}

resource "a_b" "c" { # comment with { brace
  name    = "x-${var.v}"
  direct  = "lit"
  through = local.l
  missing = var.nowhere
  nothing = null
  list    = ["a", "b"]

  nested {
    k = "static"
  }
  dynamic "nested" {
    for_each = var.things
    content {
      k = nested.value
    }
  }
}
`

func TestParseResolveInsert(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	mods := Load(repo.Open(dir))
	if len(mods) != 1 || len(mods[0].Files) != 1 {
		t.Fatalf("%+v", mods)
	}
	m := mods[0]
	f, b := m.Resource("a_b", "c")
	if b == nil || b.Line != 9 {
		t.Fatalf("%+v", b)
	}
	st, dyn := b.Children("nested")
	if len(st) != 1 || len(dyn) != 1 || f.Expr(dyn[0].Attr("k")) != "nested.value" {
		t.Fatalf("children: %d static, %d dynamic", len(st), len(dyn))
	}
	if l, why := m.Resolve(f, b.Attr("direct")); why != "" || l.Value != "lit" || string(f.Data[l.Start:l.End]) != "lit" || l.Via != "" {
		t.Errorf("direct: %+v %s", l, why)
	}
	if l, why := m.Resolve(f, b.Attr("through")); why != "" || l.Value != "from-default" || l.Line != 2 || l.Via != "local.l -> var.v" {
		t.Errorf("through: %+v %s", l, why)
	}
	if l, why := m.Resolve(f, b.Attr("nothing")); why != "" || !l.Bare {
		t.Errorf("null: %+v %s", l, why)
	}
	for attr, want := range map[string]string{"missing": "not defined", "name": "does not evaluate", "list": "does not evaluate"} {
		if _, why := m.Resolve(f, b.Attr(attr)); !strings.Contains(why, want) {
			t.Errorf("%s: %q", attr, why)
		}
	}
	out := string(InsertAttr(f.Data, b, "added", "v", "absent", "direct"))
	if !strings.Contains(out, "  direct  = \"lit\"\n  added   = \"v\"\n  through = local.l\n") || len(out) != len(sample)+len("  added   = \"v\"\n") {
		t.Errorf("insert:\n%s", out)
	}
	if _, err := Parse([]byte(out)); err != nil {
		t.Error(err)
	}
}

// A variable takes the calling module block's argument (one local caller),
// else a root tfvars value, else its default; var.NAME[N] indexes a list.
func TestResolveThroughCallersAndTfvars(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"modules/lb/main.tf":   "variable \"pq\" {\n  default = \"ENABLED\"\n}\n\nresource \"google_compute_ssl_policy\" \"p\" {\n  post_quantum_key_exchange = var.pq\n}\n",
		"env/main.tf":          "variable \"modes\" {}\n\nmodule \"lb\" {\n  source = \"../modules/lb\"\n  pq     = var.modes[1]\n}\n",
		"env/terraform.tfvars": "modes = [\"ENABLED\", \"DEFERRED\"]\n",
	}
	for rel, body := range files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var lb *Module
	for _, m := range Load(repo.Open(dir)) {
		if m.Dir == "modules/lb" {
			lb = m
		}
	}
	f, b := lb.Resource("google_compute_ssl_policy", "p")
	l, why := lb.Resolve(f, b.Attr("post_quantum_key_exchange"))
	if why != "" || l.Value != "DEFERRED" || l.File != "env/terraform.tfvars" || l.Line != 1 || !strings.Contains(l.Via, `module "lb" in env/main.tf`) {
		t.Fatalf("%+v %s", l, why)
	}
	if got := files["env/terraform.tfvars"][l.Start:l.End]; got != "DEFERRED" {
		t.Fatalf("range %q", got)
	}
}
