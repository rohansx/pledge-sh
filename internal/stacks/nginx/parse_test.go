package nginx

import (
	"strings"
	"testing"
)

const sampleConf = `# main
user nginx;
http {
    log_format main '$remote_addr "$request"';   # trailing
    server {
        listen 443 ssl http2;
        server_name "example.com";
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ecdh_curve X25519:prime256v1;  # curves
        location ~ \.php$ { return 200 "a;b{c}"; }
    }
}
`

func TestParse(t *testing.T) {
	c, err := Parse([]byte(sampleConf))
	if err != nil {
		t.Fatal(err)
	}
	curves := c.Find("ssl_ecdh_curve")
	if len(curves) != 1 || curves[0].Line != 9 || curves[0].Args[0] != "X25519:prime256v1" {
		t.Fatalf("%+v", curves)
	}
	if curves[0].Parent.Name != "server" || curves[0].Parent.Parent.Name != "http" {
		t.Fatal("parents wrong")
	}
	ret := c.Find("return")[0]
	if ret.Args[1] != "a;b{c}" {
		t.Fatalf("quoted arg: %q", ret.Args[1])
	}
	lf := c.Find("log_format")[0]
	if lf.Args[1] != `$remote_addr "$request"` {
		t.Fatalf("log_format arg: %q", lf.Args[1])
	}
}

func TestStructuredEdits(t *testing.T) {
	c, _ := Parse([]byte(sampleConf))
	d := c.Find("ssl_ecdh_curve")[0]
	out := string(ReplaceArgs(c.Data, d, "X25519MLKEM768/secp384r1"))
	if !strings.Contains(out, "        ssl_ecdh_curve X25519MLKEM768/secp384r1;  # curves\n") {
		t.Fatalf("replace:\n%s", out)
	}
	// Everything else is byte-identical.
	if strings.Replace(out, "X25519MLKEM768/secp384r1", "X25519:prime256v1", 1) != sampleConf {
		t.Fatal("unrelated bytes changed")
	}
	out = string(InsertAfter(c.Data, d, "ssl_prefer_server_ciphers off;"))
	if !strings.Contains(out, "ssl_ecdh_curve X25519:prime256v1;  # curves\n        ssl_prefer_server_ciphers off;\n        location") {
		t.Fatalf("insert after:\n%s", out)
	}
	out = string(InsertBefore(c.Data, d, "ssl_x 1;"))
	if !strings.Contains(out, "        ssl_x 1;\n        ssl_ecdh_curve X25519") {
		t.Fatalf("insert before:\n%s", out)
	}
	out = string(Remove(c.Data, c.Find("ssl_protocols")[0]))
	if strings.Contains(out, "ssl_protocols") || !strings.Contains(out, "server_name \"example.com\";\n        ssl_ecdh_curve") {
		t.Fatalf("remove:\n%s", out)
	}
	http := c.Find("http")[0]
	out = string(InsertInBlock(c.Data, http, "log_format kx '$ssl_curve';"))
	if !strings.Contains(out, "http {\n    log_format kx '$ssl_curve';\n    log_format main") {
		t.Fatalf("insert in block:\n%s", out)
	}
	if _, err := Parse([]byte(out)); err != nil {
		t.Fatal(err)
	}
}

func TestParseTemplates(t *testing.T) {
	src := `server {
  listen {{ .Values.port }} ssl;
  ssl_ecdh_curve {{ .Values.tls.curves | default "X25519" }};
  ssl_protocols ${TLS_PROTOCOLS};
  {% if ocsp %}
  ssl_stapling on;
  {% endif %}
  ssl_ciphers <%= @ciphers %>;
}
`
	c, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	d := c.Find("ssl_ecdh_curve")[0]
	if !d.Templated() || len(d.Args) != 1 || !strings.Contains(d.Args[0], ".Values.tls.curves") {
		t.Fatalf("%+v", d)
	}
	if !c.Find("ssl_protocols")[0].Templated() || len(c.Find("ssl_stapling")) != 1 || !c.Find("ssl_ciphers")[0].Templated() {
		t.Fatal("template handling")
	}
}

func TestParseErrors(t *testing.T) {
	for _, bad := range []string{"server {", "}", "listen 80", `a "unterminated;`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A Jinja macro call on a line of its own is not a directive without a
// semicolon; it used to make the whole file unreadable (frappe/bench).
func TestParseStandaloneExpression(t *testing.T) {
	cfg, err := Parse([]byte("{{ upstreams(sites) }}\nserver {\n    listen {{ port }} ssl;\n    {{ extra_locations() }}\n    {{ key }} {{ value }};\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Dirs) != 1 || cfg.Dirs[0].Name != "server" || cfg.Dirs[0].Line != 2 {
		t.Fatalf("%+v", cfg.Dirs)
	}
	inner := cfg.Dirs[0].Block
	if len(inner) != 2 || inner[0].Name != "listen" || inner[1].Name != "{{ key }}" || inner[1].Line != 5 {
		t.Fatalf("%+v", inner)
	}
}
