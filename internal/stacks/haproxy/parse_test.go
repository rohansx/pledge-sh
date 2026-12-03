package haproxy

import (
	"reflect"
	"testing"
)

const sample = `# comment
global
    log stdout format raw local0   # trailing comment
    ssl-default-bind-curves X25519:prime256v1
    ssl-default-bind-options prefer-client-ciphers ssl-min-ver TLSv1.2 no-tls-tickets

{% if tls %}
frontend "web site"
    bind *:443 ssl crt /etc/haproxy/site.pem curves {{ haproxy_curves | default('X25519') }} alpn h2,http/1.1
    http-request set-header X-Note "a # b" if { ssl_fc }
{% endif %}
{{BACKENDS}}
backend app
    server a 10.0.0.1:80 check
`

func TestParseSectionsAndSpans(t *testing.T) {
	cfg := Parse([]byte(sample))
	var kinds []string
	for _, s := range cfg.Sections {
		kinds = append(kinds, s.Kind)
	}
	if !reflect.DeepEqual(kinds, []string{"global", "frontend", "backend"}) {
		t.Fatalf("sections %v", kinds)
	}
	if cfg.Sections[1].Name != "web site" {
		t.Fatalf("quoted section name: %q", cfg.Sections[1].Name)
	}
	d := cfg.Find("global", "ssl-default-bind-curves")
	if len(d) != 1 || d[0].Num != 4 || d[0].Tokens[1] != "X25519:prime256v1" {
		t.Fatalf("%+v", d)
	}
	if got := string(cfg.Data[d[0].Spans[1][0]:d[0].Spans[1][1]]); got != "X25519:prime256v1" {
		t.Fatalf("span covers %q", got)
	}
	log := cfg.Find("global", "log")[0]
	if len(log.Tokens) != 5 || log.Tokens[4] != "local0" {
		t.Fatalf("comment not stripped: %v", log.Tokens)
	}
	bind := cfg.Find("frontend", "bind")[0]
	i := bind.Arg("curves", 2)
	if i < 0 || bind.Tokens[i] != "{{ haproxy_curves | default('X25519') }}" || !bind.Templated() {
		t.Fatalf("template expression must stay one word: %v", bind.Tokens)
	}
	if bind.Tokens[len(bind.Tokens)-1] != "h2,http/1.1" {
		t.Fatalf("%v", bind.Tokens)
	}
	hdr := cfg.Find("frontend", "http-request")[0]
	if hdr.Tokens[3] != "a # b" {
		t.Fatalf("quoted # is not a comment: %v", hdr.Tokens)
	}
	if len(cfg.Find("backend", "server")) != 1 {
		t.Fatal("backend lost after template lines")
	}
}

func TestEditsChangeOnlyTheirBytes(t *testing.T) {
	cfg := Parse([]byte(sample))
	d := cfg.Find("global", "ssl-default-bind-curves")[0]
	o := cfg.Find("global", "ssl-default-bind-options")[0]
	var e edits
	e.replace(d.Spans[1], "X25519MLKEM768/secp384r1")
	e.removeToken(o, 4)
	e.appendWords(cfg.Find("global", "log")[0], "info")
	e.insertAfter(o, "    ", "one")
	e.insertAfter(o, "    ", "two")
	got := string(e.apply(cfg.Data))
	want := `# comment
global
    log stdout format raw local0 info   # trailing comment
    ssl-default-bind-curves X25519MLKEM768/secp384r1
    ssl-default-bind-options prefer-client-ciphers ssl-min-ver TLSv1.2
    one
    two
` + sample[len("# comment\nglobal\n    log stdout format raw local0   # trailing comment\n    ssl-default-bind-curves X25519:prime256v1\n    ssl-default-bind-options prefer-client-ciphers ssl-min-ver TLSv1.2 no-tls-tickets\n"):]
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	var e2 edits
	e2.removeLine(cfg.Data, d)
	if got := string(e2.apply(cfg.Data)); got != sample[:len("# comment\nglobal\n    log stdout format raw local0   # trailing comment\n")]+sample[len("# comment\nglobal\n    log stdout format raw local0   # trailing comment\n    ssl-default-bind-curves X25519:prime256v1\n"):] {
		t.Fatalf("removeLine:\n%s", got)
	}
}
