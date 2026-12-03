package envoy

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func mustDoc(t *testing.T, s string) *ydoc {
	t.Helper()
	d, err := parseYAML([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestYAMLScalarEdits(t *testing.T) {
	src := "a: 1\n---\n# café ünïcode\nb:\n  \"k\": 'old'  # keep\n  ref: !Ref Old\n  plain: value here\n"
	d := mustDoc(t, src)
	if len(d.docs) != 2 {
		t.Fatalf("docs: %d", len(d.docs))
	}
	b := mapPath(d.roots()[1], "b")
	_, v := mapGet(b, "k")
	out, err := d.setScalar(v, "new")
	if err != nil || string(out) != "a: 1\n---\n# café ünïcode\nb:\n  \"k\": 'new'  # keep\n  ref: !Ref Old\n  plain: value here\n" {
		t.Fatalf("%v\n%s", err, out)
	}
	_, v = mapGet(b, "ref")
	out, err = d.setScalar(v, "New")
	if err != nil || string(out) != "a: 1\n---\n# café ünïcode\nb:\n  \"k\": 'old'  # keep\n  ref: !Ref New\n  plain: value here\n" {
		t.Fatalf("%v\n%s", err, out)
	}
	// Text with escapes is not edited blind.
	d = mustDoc(t, `k: "a\tb"`+"\n")
	_, v = mapGet(d.roots()[0], "k")
	if _, err := d.setScalar(v, "x"); err == nil {
		t.Fatal("escaped scalar edited")
	}
}

func TestYAMLListEdits(t *testing.T) {
	for _, c := range []struct{ name, src, want string }{
		{"block", "p:\n  curves:\n    - X25519\n    - P-256\n  next: 1\n", "p:\n  curves:\n    - A\n    - B\n    - C\n  next: 1\n"},
		{"block-flush", "p:\n  curves:\n  - X25519 # c\n  - P-256 # d\n  next: 1\n", "p:\n  curves:\n  - A\n  - B\n  - C # d\n  next: 1\n"},
		{"flow", "p:\n  curves: [ \"X25519\", \"P-256\" ] # c\n", "p:\n  curves: [\"A\", \"B\", \"C\"] # c\n"},
		{"scalar", "p:\n  curves: \"P-256\"\n", "p:\n  curves: [\"A\", \"B\", \"C\"]\n"},
		{"multiline-flow", "p:\n  curves: [X25519,\n    P-256]\n  z: 1\n", "p:\n  curves: [A, B, C]\n  z: 1\n"},
	} {
		d := mustDoc(t, c.src)
		_, v := mapGet(mapPath(d.roots()[0], "p"), "curves")
		out, err := d.setList(v, []string{"A", "B", "C"})
		if err != nil || string(out) != c.want {
			t.Errorf("%s: %v\n%s", c.name, err, out)
		}
		if _, err := parseYAML(out); err != nil {
			t.Errorf("%s: result does not parse: %v", c.name, err)
		}
	}
}

func TestYAMLAddKey(t *testing.T) {
	v := ym("ecdh_curves", yl("A", "B"))
	for _, c := range []struct{ name, src, want string }{
		{"block", "ctx:\n  alpn: [h2]\n  certs: 1\n", "ctx:\n  tls_params:\n    ecdh_curves: [A, B]\n  alpn: [h2]\n  certs: 1\n"},
		{"after-dash", "l:\n- ctx:\n    alpn: [h2]\n", "l:\n- ctx:\n    tls_params:\n      ecdh_curves: [A, B]\n    alpn: [h2]\n"},
		{"flow-empty", "ctx: {}\n", "ctx: {tls_params: {ecdh_curves: [A, B]}}\n"},
		{"flow", "ctx: {alpn: [h2]}\n", "ctx: {tls_params: {ecdh_curves: [A, B]}, alpn: [h2]}\n"},
		{"json", "{\n\t\"ctx\": {\n\t\t\"alpn\": [\"h2\"]\n\t}\n}\n", "{\n\t\"ctx\": {\n\t\t\"tls_params\": {\"ecdh_curves\": [\"A\", \"B\"]},\n\t\t\"alpn\": [\"h2\"]\n\t}\n}\n"},
	} {
		d := mustDoc(t, c.src)
		root := d.roots()[0]
		var m *yaml.Node
		if c.name == "after-dash" {
			m = mapPath(mapPath(root, "l").Content[0], "ctx")
		} else {
			m = mapPath(root, "ctx")
		}
		out, err := d.addKey(m, "tls_params", v)
		if err != nil || string(out) != c.want {
			t.Errorf("%s: %v\n%q", c.name, err, out)
			continue
		}
		if _, err := parseYAML(out); err != nil {
			t.Errorf("%s: result does not parse: %v", c.name, err)
		}
	}
	// A mapping whose only key shares its line with a list dash has no line
	// of its own to insert above: the edit is refused, not improvised.
	d := mustDoc(t, "l:\n- only: 1\n")
	if _, err := d.addKey(mapPath(d.roots()[0], "l").Content[0], "k", ys("v")); err == nil {
		t.Error("expected refusal")
	}
}
