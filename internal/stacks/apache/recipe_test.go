package apache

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

func fixOne(t *testing.T, dir, file string, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	t.Helper()
	for _, e := range detect(t, dir) {
		if e.File == file {
			return Stack{}.Fix(repo.Open(dir), e, kx, fc)
		}
	}
	t.Fatalf("no endpoint in %s", file)
	return nil, nil
}

// On the real repositories the edit changes the group list and nothing else.
func TestFixRealReposChangeOnlyTheGroupList(t *testing.T) {
	for _, c := range []struct {
		pin            realrepo.Pin
		file, old, new string
	}{
		{realrepo.WPAppAPIApache, "ssl-params.conf", "SSLOpenSSLConfCmd Curves X25519:secp521r1:secp384r1:prime256v1", "SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1"},
		{realrepo.JBlondApache, "config/ssl.conf", "SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:secp521r1:secp384r1:secp256r1", "SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1"},
		{realrepo.H5BPApache, "h5bp/tls/policy_strict.conf", "SSLOpenSSLConfCmd ECDHParameters X25519", "SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1"},
	} {
		dir := realrepo.Checkout(t, c.pin)
		before := read(t, dir, c.file)
		if strings.Count(before, c.old) != 1 {
			t.Fatalf("%s: fixture changed", c.file)
		}
		ch, err := fixOne(t, dir, c.file, kxFor(t, policy.Aligned), stack.FixContext{})
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		if got := read(t, dir, c.file); got != strings.Replace(before, c.old, c.new, 1) {
			t.Errorf("%s: unexpected bytes changed:\n%s", c.file, got)
		}
		if len(ch.Files) != 1 || ch.Files[0] != c.file {
			t.Errorf("%s: %+v", c.file, ch)
		}
		_, err = fixOne(t, dir, c.file, kxFor(t, policy.Aligned), stack.FixContext{})
		var nc *stack.NoChange
		if !errors.As(err, &nc) {
			t.Errorf("%s: second run: %v", c.file, err)
		}
	}
}

// h5bp's virtual host template sets no list: one line ahead of the virtual
// host covers it, and the endpoint keeps its identity.
func TestFixUnsetOnH5BPTemplate(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.H5BPApache)
	const file = "vhosts/templates/example.com.conf"
	before := read(t, dir, file)
	id := byFile(detect(t, dir))[file].ID
	if _, err := fixOne(t, dir, file, kxFor(t, policy.Aligned), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(before, "<VirtualHost *:443>", "SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1\n<VirtualHost *:443>", 1)
	if got := read(t, dir, file); got != want || got == before {
		t.Fatalf("unexpected bytes changed:\n%s", got)
	}
	after := byFile(detect(t, dir))[file]
	if after.ID != id || !after.GroupsSet || code(after, policy.Aligned) != finding.Ready {
		t.Fatalf("after: %+v", after)
	}
}

func TestFixEnablesTLS13(t *testing.T) {
	for name, c := range map[string][2]string{
		"prefixed": {
			"SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1 -TLSv1.3\nSSLOpenSSLConfCmd Curves \"X25519:prime256v1\"\n",
			"SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1 -TLSv1.3 +TLSv1.3\nSSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1\n",
		},
		"bare": {
			"<VirtualHost *:443>\n\tSSLEngine on\n\tSSLProtocol TLSv1.2\n</VirtualHost>\n",
			"SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1\n<VirtualHost *:443>\n\tSSLEngine on\n\tSSLProtocol -all +TLSv1.2 +TLSv1.3\n</VirtualHost>\n",
		},
		"server scope, nested": {
			"<IfModule mod_ssl.c>\n    SSLEngine on\n    SSLProtocol -all +TLSv1.2\n    SSLCertificateFile /c.pem\n</IfModule>\nServerName x\n",
			"<IfModule mod_ssl.c>\n    SSLEngine on\n    SSLProtocol -all +TLSv1.2 +TLSv1.3\n    SSLCertificateFile /c.pem\n    SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1\n</IfModule>\nServerName x\n",
		},
	} {
		dir := writeTree(t, map[string]string{"ssl.conf": c[0]})
		if _, err := fixOne(t, dir, "ssl.conf", kxFor(t, policy.Aligned), stack.FixContext{}); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := read(t, dir, "ssl.conf"); got != c[1] {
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
		"a/ssl.conf": "SSLProtocol all -SSLv3\nSSLOpenSSLConfCmd Curves X25519\n",
		"b/ssl.conf": "    SSLOpenSSLConfCmd Curves X25519\n",
	})
	for file, want := range map[string]string{
		"a/ssl.conf": "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Curves X25519MLKEM768\n",
		"b/ssl.conf": "    SSLOpenSSLConfCmd Curves X25519MLKEM768\n    SSLProtocol -all +TLSv1.3\n",
	} {
		if _, err := fixOne(t, dir, file, kx, stack.FixContext{}); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if got := read(t, dir, file); got != want {
			t.Errorf("%s:\n got %q\nwant %q", file, got, want)
		}
	}
}

func TestFixTemplatedValueIsUnresolved(t *testing.T) {
	dir := writeTree(t, map[string]string{"ssl.conf.j2": "SSLOpenSSLConfCmd Curves {{ apache_curves }}\n"})
	_, err := fixOne(t, dir, "ssl.conf.j2", kxFor(t, policy.Aligned), stack.FixContext{})
	var un *stack.Unresolved
	if !errors.As(err, &un) || un.Expr != "{{ apache_curves }}" || un.Line != 1 {
		t.Fatalf("%v", err)
	}
}

func TestFixLibraryTooOld(t *testing.T) {
	conf := "<VirtualHost *:443>\n    SSLEngine on\n    SSLOpenSSLConfCmd Curves X25519:prime256v1\n</VirtualHost>\n"
	dir := writeTree(t, map[string]string{"site.conf": conf})
	_, err := fixOne(t, dir, "site.conf", kxFor(t, policy.Aligned), stack.FixContext{Live: stack.LiveFacts{LibraryVersion: "3.0.13"}})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "no ML-KEM") || read(t, dir, "site.conf") != conf {
		t.Fatalf("%v", err)
	}
	df := "FROM httpd:2.4-bookworm\nCOPY site.conf /usr/local/apache2/conf/extra/site.conf\n"
	dir = writeTree(t, map[string]string{"site.conf": conf, "Dockerfile": df})
	ch, err := fixOne(t, dir, "site.conf", kxFor(t, policy.Aligned), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "Dockerfile"); got != strings.Replace(df, "httpd:2.4-bookworm", "httpd:2.4", 1) {
		t.Fatalf("Dockerfile:\n%s", got)
	}
	if len(ch.Files) != 2 || !strings.Contains(read(t, dir, "site.conf"), "Curves X25519MLKEM768/secp384r1") {
		t.Fatalf("%+v", ch)
	}
}

func TestGroupSyntax(t *testing.T) {
	var gs stack.GroupSyntax = Stack{}
	if got := gs.RenderGroups(kxFor(t, policy.Compatible)); got != "X25519MLKEM768/X25519:secp384r1" {
		t.Fatal(got)
	}
	if groups, tiers := gs.ParseGroups("X25519MLKEM768:secp384r1"); len(groups) != 2 || len(tiers) != 1 {
		t.Fatalf("%v %v", groups, tiers)
	}
}

func TestParseVersion(t *testing.T) {
	lf := parseVersion("Server version: Apache/2.4.58 (Ubuntu)\nServer built:   2025\nOpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n")
	if lf.StackVersion != "2.4.58" || lf.LibraryVersion != "3.0.13" {
		t.Fatalf("%+v", lf)
	}
}

// Two arms of a Jinja conditional are alternatives, not a sequence where the
// last list wins (open-contracting/deploy). The arm that lists the hybrid in
// the same tier as classical curves is an endpoint of its own and is fixed;
// the arm its author left classical for hosts with an older OpenSSL is
// reported and left alone, because a hybrid group there stops httpd.
func TestTemplateArmsAreAlternatives(t *testing.T) {
	const conf = "<IfModule ssl_module>\n" +
		"{%- if grains.osmajorrelease|int >= 26 %}\n" +
		"    SSLProtocol -all +TLSv1.2 +TLSv1.3\n" +
		"    SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1:secp384r1\n" +
		"{%- else %}\n" +
		"    SSLProtocol -all +TLSv1.2 +TLSv1.3\n" +
		"    SSLOpenSSLConfCmd Curves X25519:prime256v1:secp384r1\n" +
		"{%- endif %}\n" +
		"    SSLSessionTickets off\n" +
		"</IfModule>\n"
	dir := writeTree(t, map[string]string{"conf/tls.conf": conf})
	r := repo.Open(dir)
	eps, err := Stack{}.Detect(r)
	if err != nil || len(eps) != 2 {
		t.Fatalf("want one endpoint per arm, got %v %+v", err, eps)
	}
	newer, older := eps[0], eps[1]
	if newer.Line != 4 || older.Line != 7 || newer.ID == older.ID {
		t.Fatalf("%+v", eps)
	}
	if f := finding.Classify(newer, kxFor(t, policy.Aligned)); f.Code != finding.FallbackTrap {
		t.Fatalf("newer arm: %s", f.Code)
	}
	// The test server for one arm must not carry the other arm's list.
	_, s, err := findSite(r, newer.ID)
	if err != nil {
		t.Fatal(err)
	}
	tree, _ := scan(r)
	if txt := tree.effectiveText(s, ""); strings.Count(txt, "Curves") != 1 || !strings.Contains(txt, "X25519MLKEM768:X25519") || strings.Count(txt, "SSLProtocol") != 1 {
		t.Fatalf("effective text of the newer arm:\n%s", txt)
	}

	var bl *stack.Blocked
	if _, err := (Stack{}).Fix(r, older, kxFor(t, policy.Aligned), stack.FixContext{}); !errors.As(err, &bl) ||
		!strings.Contains(bl.Reason, "else of if grains.osmajorrelease|int >= 26") {
		t.Fatalf("older arm: want a blocker naming the condition, got %v", err)
	}
	if read(t, dir, "conf/tls.conf") != conf {
		t.Fatal("the blocked arm was edited")
	}
	if _, err := (Stack{}).Fix(r, newer, kxFor(t, policy.Aligned), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	got := read(t, dir, "conf/tls.conf")
	if !strings.Contains(got, "Curves X25519MLKEM768/secp384r1\n{%- else %}") || !strings.Contains(got, "Curves X25519:prime256v1:secp384r1\n{%- endif %}") {
		t.Fatalf("only the newer arm may change:\n%s", got)
	}
	// Both endpoints keep their identity after the edit.
	after, _ := Stack{}.Detect(r)
	if len(after) != 2 || after[0].ID != newer.ID || after[1].ID != older.ID {
		t.Fatalf("%+v", after)
	}
}

// A list that a later list in the same arm overrides is not an alternative.
func TestSameArmListsStayOneEndpoint(t *testing.T) {
	dir := writeTree(t, map[string]string{"tls.conf": "{% if tls %}\nSSLOpenSSLConfCmd Curves X25519\nSSLOpenSSLConfCmd Curves secp384r1\n{% endif %}\n"})
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil || len(eps) != 1 || eps[0].Line != 3 {
		t.Fatalf("%v %+v", err, eps)
	}
}

// A classical list alone in an arm whose condition tests a version is gated
// on purpose even when no sibling arm lists the hybrid: the condition picks
// hosts by release, and nothing says those hosts have ML-KEM.
func TestLoneVersionGatedArmIsBlocked(t *testing.T) {
	const conf = "<IfModule ssl_module>\n" +
		"    SSLProtocol -all +TLSv1.2 +TLSv1.3\n" +
		"{% if ansible_distribution_version is version('24.04', '<=') %}\n" +
		"    SSLOpenSSLConfCmd Curves X25519:prime256v1\n" +
		"{% endif %}\n" +
		"</IfModule>\n"
	dir := writeTree(t, map[string]string{"conf/tls.conf": conf})
	r := repo.Open(dir)
	eps, err := Stack{}.Detect(r)
	if err != nil || len(eps) != 1 {
		t.Fatalf("%v %+v", err, eps)
	}
	var bl *stack.Blocked
	if _, err := (Stack{}).Fix(r, eps[0], kxFor(t, policy.Aligned), stack.FixContext{}); !errors.As(err, &bl) ||
		!strings.Contains(bl.Reason, "version('24.04', '<=')") {
		t.Fatalf("want a blocker naming the version test, got %v", err)
	}
	if read(t, dir, "conf/tls.conf") != conf {
		t.Fatal("the gated arm was edited")
	}

	// A condition that tests no version leaves the list fixable.
	plain := strings.Replace(conf, "ansible_distribution_version is version('24.04', '<=')", "apache_tls_enabled", 1)
	dir = writeTree(t, map[string]string{"conf/tls.conf": plain})
	r = repo.Open(dir)
	eps, _ = Stack{}.Detect(r)
	if _, err := (Stack{}).Fix(r, eps[0], kxFor(t, policy.Aligned), stack.FixContext{}); err != nil {
		t.Fatalf("ungated list: %v", err)
	}
}

// Each arm is judged with the SSLProtocol of its own arm, and a protocol
// change for one arm edits that arm's directive, not the last one in the file.
func TestArmUsesItsOwnSSLProtocol(t *testing.T) {
	const conf = "<IfModule ssl_module>\n" +
		"{% if legacy_clients %}\n" +
		"    SSLProtocol -all +TLSv1.2\n" +
		"    SSLOpenSSLConfCmd Curves X25519:prime256v1\n" +
		"{% else %}\n" +
		"    SSLProtocol -all +TLSv1.2 +TLSv1.3\n" +
		"    SSLOpenSSLConfCmd Curves X25519:secp384r1\n" +
		"{% endif %}\n" +
		"</IfModule>\n"
	dir := writeTree(t, map[string]string{"conf/tls.conf": conf})
	r := repo.Open(dir)
	eps, err := Stack{}.Detect(r)
	if err != nil || len(eps) != 2 {
		t.Fatalf("%v %+v", err, eps)
	}
	var legacy finding.Endpoint
	for _, e := range eps {
		if e.Line == 4 {
			legacy = e
		}
	}
	if legacy.TLS13 {
		t.Fatalf("the legacy arm allows TLS 1.3 only in the other arm: %+v", legacy)
	}
	for _, src := range legacy.Sources {
		if src.Role == "tls_versions" && src.Line != 3 {
			t.Fatalf("legacy arm reads SSLProtocol at line %d, want 3", src.Line)
		}
	}
	if _, err := (Stack{}).Fix(r, legacy, kxFor(t, policy.Aligned), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	got := read(t, dir, "conf/tls.conf")
	if !strings.Contains(got, "{% if legacy_clients %}\n    SSLProtocol -all +TLSv1.2 +TLSv1.3\n") ||
		!strings.Contains(got, "{% else %}\n    SSLProtocol -all +TLSv1.2 +TLSv1.3\n    SSLOpenSSLConfCmd Curves X25519:secp384r1\n") {
		t.Fatalf("the protocol edit must land in the legacy arm only:\n%s", got)
	}
}

// A version test hidden behind a name: a comparison against a dotted
// version literal, or a variable whose definition in the repository's
// YAML (role defaults, vars, set_fact) is itself a version test. A
// variable defined as a plain boolean leaves the list fixable.
func TestVersionTestBehindVariable(t *testing.T) {
	arm := func(cond string) string {
		return "<IfModule ssl_module>\n    SSLProtocol -all +TLSv1.2 +TLSv1.3\n{% if " + cond + " %}\n    SSLOpenSSLConfCmd Curves X25519:prime256v1\n{% endif %}\n</IfModule>\n"
	}
	for _, c := range []struct {
		name, cond, defaults, want string
	}{
		{"literal", "openssl_lib >= '3.0.2'", "", "openssl_lib >= '3.0.2'"},
		{"defaults", "el9_host", "el9_host: \"{{ ansible_distribution_major_version is version('9', '==') }}\"\nhttpd_port: 443\n", "roles/web/defaults/main.yml:1"},
		{"plain", "use_curves", "use_curves: true\n", ""},
	} {
		files := map[string]string{"roles/web/templates/tls.conf.j2": arm(c.cond)}
		if c.defaults != "" {
			files["roles/web/defaults/main.yml"] = c.defaults
		}
		dir := writeTree(t, files)
		r := repo.Open(dir)
		eps, err := Stack{}.Detect(r)
		if err != nil || len(eps) != 1 {
			t.Fatalf("%s: %v %+v", c.name, err, eps)
		}
		_, err = (Stack{}).Fix(r, eps[0], kxFor(t, policy.Aligned), stack.FixContext{})
		var bl *stack.Blocked
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: want fixable, got %v", c.name, err)
		case c.want != "" && (!errors.As(err, &bl) || !strings.Contains(bl.Reason, c.want)):
			t.Errorf("%s: want a blocker naming %q, got %v", c.name, c.want, err)
		}
	}
}
