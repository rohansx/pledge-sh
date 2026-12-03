package haproxy

import (
	"errors"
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

func kxFor(t *testing.T, p policy.Profile) policy.KX {
	t.Helper()
	kx, err := policy.ProfileKX(p)
	if err != nil {
		t.Fatal(err)
	}
	return kx
}

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fixOne applies the recipe to the endpoint in file and returns the change.
func fixOne(t *testing.T, dir, file string, line int, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	t.Helper()
	for _, e := range detect(t, dir) {
		if e.File == file && (line == 0 || e.Line == line) {
			return Stack{}.Fix(repo.Open(dir), e, kx, fc)
		}
	}
	t.Fatalf("no endpoint in %s", file)
	return nil, nil
}

// The edit on the real repository changes the group list and nothing else.
func TestFixRustyIPChangesOnlyTheGroupList(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.RustyIPHAProxy)
	before := read(t, dir, "haproxy/haproxy.cfg")
	ch, err := fixOne(t, dir, "haproxy/haproxy.cfg", 0, kxFor(t, policy.Aligned), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(before, "ssl-default-bind-curves X25519:prime256v1:secp384r1", "ssl-default-bind-curves X25519MLKEM768/secp384r1", 1)
	if got := read(t, dir, "haproxy/haproxy.cfg"); got != want || got == before {
		t.Fatalf("unexpected bytes changed:\n%s", got)
	}
	if len(ch.Files) != 1 || ch.Files[0] != "haproxy/haproxy.cfg" || len(ch.Steps) != 1 {
		t.Fatalf("%+v", ch)
	}
	// The template is a separate endpoint and was not touched.
	if !strings.Contains(read(t, dir, "deploy/ansible/roles/app/templates/haproxy.cfg.j2"), "ssl-default-bind-curves prime256v1:X25519:secp384r1") {
		t.Fatal("the Ansible template was edited by the fix for haproxy.cfg")
	}
	// A second run from the fixed copy has nothing left to change.
	_, err = fixOne(t, dir, "haproxy/haproxy.cfg", 0, kxFor(t, policy.Aligned), stack.FixContext{})
	var nc *stack.NoChange
	if !errors.As(err, &nc) {
		t.Fatalf("second run: %v", err)
	}
}

func TestFixBindLevelCurves(t *testing.T) {
	dir := writeTree(t, map[string]string{"haproxy.cfg": "frontend fe\n    bind :443 ssl crt /c.pem curves \"X25519:prime256v1\" alpn h2 # edge\n    bind :80\n"})
	if _, err := fixOne(t, dir, "haproxy.cfg", 0, kxFor(t, policy.Compatible), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "haproxy.cfg"); got != "frontend fe\n    bind :443 ssl crt /c.pem curves X25519MLKEM768/X25519:secp384r1 alpn h2 # edge\n    bind :80\n" {
		t.Fatalf("%q", got)
	}
}

func TestFixUnsetAddsDefaultToGlobal(t *testing.T) {
	dir := writeTree(t, map[string]string{"haproxy.cfg": "global\n\tmaxconn 100\n\tssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256 # keep\n\tlog stdout local0\n\ndefaults\n\tmode http\nfrontend fe\n\tbind :443 ssl crt /c.pem\n"})
	ch0 := detect(t, dir)[0].ID
	ch, err := fixOne(t, dir, "haproxy.cfg", 0, kxFor(t, policy.Aligned), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	want := "global\n\tmaxconn 100\n\tssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256 # keep\n\tssl-default-bind-curves X25519MLKEM768/secp384r1\n\tlog stdout local0\n\ndefaults\n\tmode http\nfrontend fe\n\tbind :443 ssl crt /c.pem\n"
	if got := read(t, dir, "haproxy.cfg"); got != want {
		t.Fatalf("%q", got)
	}
	if len(ch.Steps) != 1 || !strings.Contains(ch.Steps[0], "global") {
		t.Fatalf("%+v", ch.Steps)
	}
	// The endpoint keeps its identity now that its list is set.
	after := detect(t, dir)
	if len(after) != 1 || after[0].ID != ch0 || !after[0].GroupsSet {
		t.Fatalf("after: %+v", after)
	}
}

// With no global section in reach, the file gets one, so the endpoint keeps
// its identity.
func TestFixUnsetWithoutGlobalSection(t *testing.T) {
	dir := writeTree(t, map[string]string{"fe.cfg": "frontend fe\n    bind :443 ssl crt /c.pem alpn h2 # public\n    bind :80\nlisten l\n    bind :8443 ssl crt /c.pem"})
	if _, err := fixOne(t, dir, "fe.cfg", 0, kxFor(t, policy.Aligned), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	before := detect(t, dir)
	want := "global\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\n\nfrontend fe\n    bind :443 ssl crt /c.pem alpn h2 # public\n    bind :80\nlisten l\n    bind :8443 ssl crt /c.pem"
	defer func() {
		after := detect(t, dir)
		if len(after) != 1 || after[0].ID != before[0].ID || !after[0].GroupsSet {
			t.Fatalf("endpoint identity lost: %+v", after)
		}
	}()
	if got := read(t, dir, "fe.cfg"); got != want {
		t.Fatalf("%q", got)
	}
}

func TestFixEnablesTLS13(t *testing.T) {
	for name, c := range map[string][2]string{
		"max-ver": {
			"global\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\n    ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2 no-tls-tickets\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
			"global\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\n    ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.3 no-tls-tickets\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		},
		"no-tlsv13 on a bind and alone in global": {
			"global\n    ssl-default-bind-curves X25519\n    ssl-default-bind-options no-tlsv13\nfrontend fe\n    bind :443 ssl crt /c.pem no-tlsv13 alpn h2\n",
			"global\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\nfrontend fe\n    bind :443 ssl crt /c.pem alpn h2\n",
		},
		"force-tlsv12": {
			"global\n    ssl-default-bind-curves X25519\n    ssl-default-bind-options force-tlsv12 no-tls-tickets\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
			"global\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\n    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		},
	} {
		dir := writeTree(t, map[string]string{"haproxy.cfg": c[0]})
		if _, err := fixOne(t, dir, "haproxy.cfg", 0, kxFor(t, policy.Aligned), stack.FixContext{}); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := read(t, dir, "haproxy.cfg"); got != c[1] {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c[1])
		}
		for _, e := range detect(t, dir) {
			if !e.TLS13 || code(e, policy.Aligned) != finding.Ready {
				t.Errorf("%s: after the fix: %+v", name, e)
			}
		}
	}
}

func TestFixDisablesTLS12WhenThePolicySaysSo(t *testing.T) {
	kx := kxFor(t, policy.Strict)
	kx.TLS12 = "disable"
	dir := writeTree(t, map[string]string{
		"a/haproxy.cfg": "global\n    ssl-default-bind-curves X25519\n    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		"b/haproxy.cfg": "global\n    ssl-default-bind-curves X25519\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		"c/haproxy.cfg": "frontend fe\n    bind :443 ssl crt /c.pem curves X25519\n",
	})
	for file, want := range map[string]string{
		"a/haproxy.cfg": "global\n    ssl-default-bind-curves X25519MLKEM768\n    ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		"b/haproxy.cfg": "global\n    ssl-default-bind-curves X25519MLKEM768\n    ssl-default-bind-options ssl-min-ver TLSv1.3\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		"c/haproxy.cfg": "frontend fe\n    bind :443 ssl crt /c.pem curves X25519MLKEM768 ssl-min-ver TLSv1.3\n",
	} {
		if _, err := fixOne(t, dir, file, 0, kx, stack.FixContext{}); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if got := read(t, dir, file); got != want {
			t.Errorf("%s:\n got %q\nwant %q", file, got, want)
		}
	}
}

func TestFixTemplatedValueIsUnresolved(t *testing.T) {
	dir := writeTree(t, map[string]string{"haproxy.cfg.j2": "global\n    ssl-default-bind-curves {{ haproxy_curves }}\nfrontend fe\n    bind :443 ssl crt /c.pem\n"})
	_, err := fixOne(t, dir, "haproxy.cfg.j2", 0, kxFor(t, policy.Aligned), stack.FixContext{})
	var un *stack.Unresolved
	if !errors.As(err, &un) || un.Expr != "{{ haproxy_curves }}" || un.Line != 2 {
		t.Fatalf("%v", err)
	}
}

// The live library version wins over anything static. With no Dockerfile to
// change, an old library is a blocker, not a guess.
func TestFixLibraryTooOld(t *testing.T) {
	cfg := "global\n    ssl-default-bind-curves X25519:prime256v1\nfrontend fe\n    bind :443 ssl crt /etc/haproxy/site.pem\n"
	dir := writeTree(t, map[string]string{"haproxy.cfg": cfg})
	_, err := fixOne(t, dir, "haproxy.cfg", 0, kxFor(t, policy.Aligned), stack.FixContext{Live: stack.LiveFacts{LibraryVersion: "3.0.13"}})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "no ML-KEM") || read(t, dir, "haproxy.cfg") != cfg {
		t.Fatalf("%v", err)
	}

	df := "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y haproxy\nCOPY haproxy.cfg /etc/haproxy/haproxy.cfg\n"
	dir = writeTree(t, map[string]string{"haproxy.cfg": cfg, "Dockerfile": df})
	ch, err := fixOne(t, dir, "haproxy.cfg", 0, kxFor(t, policy.Aligned), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "Dockerfile"); got != strings.Replace(df, "ubuntu:24.04", "ubuntu:26.04", 1) {
		t.Fatalf("Dockerfile:\n%s", got)
	}
	if len(ch.Files) != 2 || len(ch.Notes) == 0 || !strings.Contains(read(t, dir, "haproxy.cfg"), "X25519MLKEM768/secp384r1") {
		t.Fatalf("%+v", ch)
	}

	// An image with no known upgrade path is a blocker too.
	dir = writeTree(t, map[string]string{"haproxy.cfg": cfg, "Dockerfile": "FROM mycorp/haproxy-base:7\nCOPY haproxy.cfg /etc/haproxy/haproxy.cfg\n"})
	_, err = fixOne(t, dir, "haproxy.cfg", 0, kxFor(t, policy.Aligned), stack.FixContext{Live: stack.LiveFacts{LibraryVersion: "1.1.1w"}})
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "mycorp/haproxy-base:7") {
		t.Fatalf("%v", err)
	}
}

func TestGroupSyntax(t *testing.T) {
	var gs stack.GroupSyntax = Stack{}
	if got := gs.RenderGroups(kxFor(t, policy.Compatible)); got != "X25519MLKEM768/X25519:secp384r1" {
		t.Fatal(got)
	}
	groups, tiers := gs.ParseGroups("X25519MLKEM768/x25519:secp384r1")
	if strings.Join(groups, ",") != "X25519MLKEM768,X25519,P-384" || len(tiers) != 2 {
		t.Fatalf("%v %v", groups, tiers)
	}
}

// A configuration split over files: the default goes into the file with the
// global section, and TLS 1.3 is re-enabled on the bind it governs next door.
func TestFixSplitFiles(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"00-global.cfg":    "global\n    ssl-default-bind-options no-tls-tickets\n",
		"10-frontends.cfg": "frontend z\n    bind :443 ssl crt /c.pem no-tlsv13\n",
	})
	ch, err := fixOne(t, dir, "00-global.cfg", 0, kxFor(t, policy.Aligned), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "00-global.cfg"); got != "global\n    ssl-default-bind-options no-tls-tickets\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\n" {
		t.Fatalf("%q", got)
	}
	if got := read(t, dir, "10-frontends.cfg"); got != "frontend z\n    bind :443 ssl crt /c.pem\n" {
		t.Fatalf("%q", got)
	}
	if len(ch.Files) != 2 {
		t.Fatalf("%v", ch.Files)
	}
}
