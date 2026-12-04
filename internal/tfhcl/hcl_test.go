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
