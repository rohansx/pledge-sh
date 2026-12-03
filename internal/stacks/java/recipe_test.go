package java

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
)

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// changed returns the lines that differ, as "-old" and "+new" entries.
func changed(before, after string) []string {
	a, b := strings.Split(before, "\n"), strings.Split(after, "\n")
	var out []string
	for i := 0; i < len(a) || i < len(b); i++ {
		switch {
		case i >= len(a):
			out = append(out, "+"+strings.TrimSpace(b[i]))
		case i >= len(b):
			out = append(out, "-"+strings.TrimSpace(a[i]))
		case a[i] != b[i]:
			out = append(out, "-"+strings.TrimSpace(a[i]), "+"+strings.TrimSpace(b[i]))
		}
	}
	return out
}

func endpointAt(t *testing.T, dir, file string, line int) finding.Endpoint {
	t.Helper()
	for _, e := range detect(t, dir) {
		if e.File == file && (line == 0 || e.Line == line) {
			return e
		}
	}
	t.Fatalf("no endpoint at %s:%d", file, line)
	return finding.Endpoint{}
}

func strictNoTLS12(t *testing.T) (*policy.Policy, policy.KX) {
	t.Helper()
	pol, err := policy.Parse([]byte("version: 1\nkey_exchange:\n  profile: strict\n  tls12: disable\n"))
	if err != nil {
		t.Fatal(err)
	}
	kx, _ := policy.ProfileKX(policy.Strict)
	kx.TLS12 = "disable"
	return pol, kx
}

func TestRecipeCredHub(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.CredHub)
	for file, want := range map[string][]string{
		"docker/start_server.sh":  {`-"-Djdk.tls.namedGroups=secp384r1" \`, `+"-Djdk.tls.namedGroups=X25519MLKEM768,secp384r1" \`},
		"scripts/start_server.sh": {`--Djdk.tls.namedGroups="secp384r1" \`, `+-Djdk.tls.namedGroups="X25519MLKEM768,secp384r1" \`},
	} {
		before := read(t, dir, file)
		ep := endpointAt(t, dir, file, 0)
		ch, err := Stack{}.Fix(repo.Open(dir), ep, aligned(), stack.FixContext{})
		if err != nil {
			t.Fatal(err)
		}
		if got := changed(before, read(t, dir, file)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s diff %q", file, got)
		}
		if !reflect.DeepEqual(ch.Files, []string{file}) || !strings.Contains(strings.Join(ch.Notes, " "), "outbound") {
			t.Errorf("%s: files %v notes %v", file, ch.Files, ch.Notes)
		}
		if after := endpointAt(t, dir, file, 0); after.ID != ep.ID || !reflect.DeepEqual(after.Groups, []string{"X25519MLKEM768", "P-384"}) {
			t.Errorf("after %+v", after)
		}
	}
}

func TestRecipeSynthetic(t *testing.T) {
	files := map[string]string{
		"Dockerfile":           "FROM eclipse-temurin:21-jdk\nENV JAVA_TOOL_OPTIONS=\"-Djdk.tls.namedGroups=secp256r1 -Djdk.tls.server.protocols=TLSv1.2\"\n",
		"jre/Dockerfile":       "FROM eclipse-temurin:21-jre\nCMD java -Djdk.tls.namedGroups=secp256r1 -jar /app.jar\n",
		"conf/java.security":   "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.3, RC4\n",
		"src/main/java/T.java": "class T { void f(javax.net.ssl.SSLParameters p) {\n  System.setProperty(\"jdk.tls.namedGroups\", \"secp256r1\");\n  p.setNamedGroups(new String[] {\"x25519\", \"secp384r1\"});\n} }\n",
	}
	dir := writeTree(t, files)
	_, strict := strictNoTLS12(t)
	if _, err := (Stack{}).Fix(repo.Open(dir), endpointAt(t, dir, "Dockerfile", 0), strict, stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, dir, "Dockerfile"), "FROM eclipse-temurin:27\nENV JAVA_TOOL_OPTIONS=\"-Djdk.tls.namedGroups=X25519MLKEM768 -Djdk.tls.server.protocols=TLSv1.3\"\n"; got != want {
		t.Errorf("Dockerfile %q", got)
	}
	// No -jre tag of JDK 27 was verified: refuse rather than guess.
	_, err := Stack{}.Fix(repo.Open(dir), endpointAt(t, dir, "jre/Dockerfile", 0), aligned(), stack.FixContext{})
	if b, ok := err.(*stack.Blocked); !ok || !strings.Contains(b.Reason, "eclipse-temurin:21-jre") {
		t.Errorf("want blocked, got %v", err)
	}
	if _, err := (Stack{}).Fix(repo.Open(dir), endpointAt(t, dir, "conf/java.security", 0), aligned(), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "conf/java.security"); got != "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4\n" {
		t.Errorf("java.security %q", got)
	}
	live := stack.FixContext{Live: stack.LiveFacts{Raw: "jdk 25.0.5.1 hybrid=true"}}
	for _, line := range []int{2, 3} {
		if _, err := (Stack{}).Fix(repo.Open(dir), endpointAt(t, dir, "src/main/java/T.java", line), aligned(), live); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{`-System.setProperty("jdk.tls.namedGroups", "secp256r1");`, `+System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,secp384r1");`,
		`-p.setNamedGroups(new String[] {"x25519", "secp384r1"});`, `+p.setNamedGroups(new String[] {"X25519MLKEM768", "secp384r1"});`}
	if got := changed(files["src/main/java/T.java"], read(t, dir, "src/main/java/T.java")); !reflect.DeepEqual(got, want) {
		t.Errorf("java diff %q", got)
	}
}

func needDocker(t *testing.T) {
	t.Helper()
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
}

func engineFix(t *testing.T, dir string, ep finding.Endpoint, pol *policy.Policy) *fix.Outcome {
	t.Helper()
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf, NoExternalClients: os.Getenv("PLEDGE_EXTERNAL_CLIENTS") == ""}).Fix(context.Background(), dir, ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// app-dating on Temurin 25, strict profile with TLS 1.2 disabled: the pin is
// confirmed by handshake and a hybrid-only list passes every test. The base
// image stays, because the running JVM already knows the hybrid group.
func TestFixAppDatingStrict(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.AppDating)
	pol, _ := strictNoTLS12(t)
	out := engineFix(t, dir, endpointAt(t, dir, "Dockerfile", 34), pol)
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	b, _ := out.Before.Test("T1")
	a, _ := out.After.Test("T1")
	if b.Observed != "X25519" || a.Observed != "X25519MLKEM768" {
		t.Errorf("T1 before %q after %q", b.Observed, a.Observed)
	}
	if out.Finding.Code != finding.PinnedClassical || !out.Finding.Confirmed {
		t.Errorf("finding %s", out.Finding.Code)
	}
	if !strings.Contains(out.Diff, `"-Djdk.tls.namedGroups=X25519MLKEM768", "-jar"`) || strings.Contains(out.Diff, "+FROM") {
		t.Errorf("diff\n%s", out.Diff)
	}
	if !strings.HasPrefix(out.RigNotes[0], "extract: ") || !strings.Contains(out.RigNotes[0], "eclipse-temurin:25") || !strings.Contains(out.RigNotes[0], "not started") {
		t.Errorf("notes %v", out.RigNotes)
	}
	if !strings.HasPrefix(out.Live.StackVersion, "25.") {
		t.Errorf("live %+v", out.Live)
	}
}

// Under the default (aligned) profile the same endpoint cannot be fixed:
// JSSE never asks for a retry toward the hybrid. The outcome is a blocker
// that says exactly that, with no change.
func TestFixAppDatingAlignedIsBlocked(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.AppDating)
	out := engineFix(t, dir, endpointAt(t, dir, "Dockerfile", 34), policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" {
		t.Fatalf("status %s\n%s", out.Status, out.Diff)
	}
	for _, w := range []string{"never asks for a retry", "no preference tiers", "T2"} {
		if !strings.Contains(out.Blocker, w) {
			t.Errorf("blocker lacks %q: %s", w, out.Blocker)
		}
	}
	if out.Before == nil || out.Before.Pass {
		t.Error("a blocked outcome still carries the baseline")
	}
}

// Temurin 21 has no hybrid group: the image moves to the verified JDK 27 tag.
func TestFixJDK21UpgradesImage(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"Dockerfile": "FROM eclipse-temurin:21\nCOPY app.jar /app.jar\nENTRYPOINT [\"java\", \"-Djdk.tls.namedGroups=secp256r1,secp384r1\", \"-jar\", \"/app.jar\"]\n"})
	pol, _ := strictNoTLS12(t)
	ep := endpointAt(t, dir, "Dockerfile", 3)
	if finding.Classify(ep, aligned()).Code != finding.LibTooOld {
		t.Fatalf("static %+v", ep)
	}
	out := engineFix(t, dir, ep, pol)
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.LibTooOld || !strings.Contains(out.Diff, "-FROM eclipse-temurin:21") || !strings.Contains(out.Diff, "+FROM eclipse-temurin:27") {
		t.Errorf("code %s\n%s", out.Finding.Code, out.Diff)
	}
	if a, _ := out.After.Test("T1"); a.Observed != "X25519MLKEM768" || !strings.HasPrefix(out.Live.StackVersion, "27.") {
		t.Errorf("after %q live %+v", a.Observed, out.Live)
	}
}

// CredHub's image is a Liberica JRE: nothing can be run, so nothing is claimed.
func TestCredHubIsUnverified(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.CredHub)
	out := engineFix(t, dir, endpointAt(t, dir, "docker/start_server.sh", 11), policy.Default())
	if out.Status != fix.Unverified || out.Diff != "" || !strings.Contains(out.Blocker, "JRE") {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
}
