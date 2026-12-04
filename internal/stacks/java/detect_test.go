package java

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func detect(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}

func where(eps []finding.Endpoint) []string {
	var out []string
	for _, e := range eps {
		out = append(out, e.File+":"+strconv.Itoa(e.Line))
	}
	sort.Strings(out)
	return out
}

func aligned() policy.KX {
	kx, _ := policy.ProfileKX(policy.Aligned)
	return kx
}

func isNoRig(err error) bool {
	_, ok := err.(*stack.ErrNoRig)
	return ok
}

// app-dating pins x25519 and secp256r1 in its ENTRYPOINT on purpose, because
// the larger post-quantum ClientHello did not get through its network.
func TestDetectAppDating(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.AppDating)
	eps := detect(t, dir)
	// The flag is JVM-wide and the service opens TLS connections (its
	// Telegram client), so the setting is listed twice: inbound, as before,
	// and as the outbound side, which the client suite judges.
	if len(eps) != 2 || eps[1].Direction != finding.Outbound || eps[1].File != "Dockerfile" || eps[1].Line != 34 || eps[1].ID == eps[0].ID {
		t.Fatalf("want the flag inbound and outbound, got %v", where(eps))
	}
	if c := finding.Classify(eps[1], aligned()).Code; c != finding.ClientPinned || !strings.Contains(eps[1].Attrs["direction"], "TelegramBotClient.java") {
		t.Errorf("outbound side classified %s, attrs %v", c, eps[1].Attrs)
	}
	e := eps[0]
	if e.File != "Dockerfile" || e.Line != 34 || !reflect.DeepEqual(e.Groups, []string{"X25519", "P-256"}) || e.GroupsRaw != "x25519,secp256r1" || !e.TLS13 {
		t.Fatalf("%+v", e)
	}
	if e.Attrs["base_image"] != "eclipse-temurin:25-jre" || e.StackVersion != "25" || e.TLSLibrary != "jdk" {
		t.Errorf("versions: %q %q %v", e.StackVersion, e.TLSLibrary, e.Attrs)
	}
	// Temurin 25.0.5.1 was observed negotiating the hybrid, so a bare "25"
	// is not enough to call the library too old.
	if e.LibraryVersion != "" {
		t.Errorf("library version %q", e.LibraryVersion)
	}
	if !strings.HasPrefix(e.Attrs["scope"], "jvm-wide") {
		t.Errorf("attrs %v", e.Attrs)
	}
	if c := finding.Classify(e, aligned()).Code; c != finding.PinnedClassical {
		t.Errorf("classified %s", c)
	}
}

// CredHub's four start scripts pin secp384r1. Its image is a Liberica JRE,
// which the sandbox cannot run a test server on.
func TestDetectCredHub(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.CredHub)
	eps := detect(t, dir)
	// Each flag is JVM-wide and CredHub also opens TLS connections, so each
	// is listed inbound and, after it, as its outbound side.
	want := []string{"docker/start_server.sh:11", "docker/start_server.sh:11", "scripts/start_server.sh:16", "scripts/start_server.sh:16",
		"scripts/start_server_grpc_backend.sh:17", "scripts/start_server_grpc_backend.sh:17", "scripts/start_server_kms.sh:43", "scripts/start_server_kms.sh:43"}
	if got := where(eps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	for i, e := range eps {
		dir := finding.Inbound
		if i%2 == 1 {
			dir = finding.Outbound
		}
		if !reflect.DeepEqual(e.Groups, []string{"P-384"}) || e.GroupsRaw != "secp384r1" || e.Direction != dir {
			t.Errorf("%+v", e)
		}
	}
	if eps[0].Attrs["base_image"] != "bellsoft/liberica-openjre-debian:25" {
		t.Errorf("attrs %v", eps[0].Attrs)
	}
	if _, err := (Stack{}).Rig(repo.Open(dir), eps[0]); !isNoRig(err) {
		t.Errorf("want no rig for a JRE image of another vendor, got %v", err)
	}
}

func TestDetectSynthetic(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"Dockerfile":         "FROM eclipse-temurin:21-jre\n# ENV JAVA_OPTS=-Djdk.tls.namedGroups=secp521r1\nENV JAVA_TOOL_OPTIONS=\"-Xmx1g -Djdk.tls.namedGroups=secp256r1,secp384r1 -Djdk.tls.server.protocols=TLSv1.2\"\nCMD [\"java\", \"-jar\", \"/app.jar\"]\n",
		"pom.xml":            "<project><properties><maven.compiler.release>21</maven.compiler.release></properties></project>\n",
		"k8s/deploy.yaml":    "spec:\n  containers:\n  - name: app\n    env:\n    - name: JAVA_OPTS   # -Djdk.tls.namedGroups=secp521r1\n      value: \"-Djdk.tls.namedGroups=x25519\"\n",
		"conf/java.security": "# jdk.tls.disabledAlgorithms=TLSv1.3\njdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, \\\n    TLSv1.3, RC4\n",
		"src/main/java/app/Tls.java": `package app;
// System.setProperty("jdk.tls.namedGroups", "secp521r1");
class Tls {
    static final String DOC = "System.setProperty(\"jdk.tls.namedGroups\", \"secp521r1\")";
    static void init(javax.net.ssl.SSLParameters p) {
        System.setProperty("jdk.tls.namedGroups", "secp256r1");
        p.setNamedGroups(new String[] {"x25519", "secp384r1"});
    }
}
`,
		"src/test/java/app/TlsTest.java": "class T { void t() { System.setProperty(\"jdk.tls.namedGroups\", \"secp256r1\"); } }\n",
		"README.md":                      "Run with -Djdk.tls.namedGroups=secp256r1\n",
	})
	eps := detect(t, dir)
	want := []string{"Dockerfile:3", "conf/java.security:2", "k8s/deploy.yaml:6", "src/main/java/app/Tls.java:6", "src/main/java/app/Tls.java:7"}
	if got := where(eps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	by := map[string]finding.Endpoint{}
	for _, e := range eps {
		by[e.File+":"+strconv.Itoa(e.Line)] = e
	}
	df := by["Dockerfile:3"]
	if df.TLS13 || !reflect.DeepEqual(df.Groups, []string{"P-256", "P-384"}) || df.LibraryVersion != "21" || df.Attrs["maven_release"] != "21" {
		t.Errorf("dockerfile %+v", df)
	}
	if c := finding.Classify(df, aligned()).Code; c != finding.LibTooOld {
		t.Errorf("dockerfile classified %s", c)
	}
	if sec := by["conf/java.security:2"]; sec.TLS13 || sec.GroupsSet {
		t.Errorf("security file %+v", sec)
	}
	if set := by["src/main/java/app/Tls.java:6"]; !reflect.DeepEqual(set.Groups, []string{"P-256"}) || set.Direction != finding.Inbound {
		t.Errorf("setProperty %+v", set)
	}
	params := by["src/main/java/app/Tls.java:7"]
	if !reflect.DeepEqual(params.Groups, []string{"X25519", "P-384"}) || params.Direction != "" || params.Attrs["direction"] == "" {
		t.Errorf("setNamedGroups %+v", params)
	}
	if _, err := (Stack{}).Rig(repo.Open(dir), params); !isNoRig(err) {
		t.Errorf("want no rig: %v", err)
	}
}

// Distroless images name the JDK in the image name and are pinned by digest
// (corona-warn-app/cwa-server); the version used to go unread, so Java 17
// was not known to lack ML-KEM.
func TestJDKMajorOfImage(t *testing.T) {
	for ref, want := range map[string]int{
		"gcr.io/distroless/java17-debian11@sha256:135cf054951c23d8d78b3a7d8c8438f22ca1c15830901d976cb9bf728717334c": 17,
		"gcr.io/distroless/java21-debian12:nonroot":                                                                 21,
		"gcr.io/distroless/java-base-debian12":                                                                      0,
		"eclipse-temurin:21-jre":                                                                                    21,
		"example.test/team/java8tools:latest":                                                                       0,
	} {
		if got := jdkMajor(ref); got != want {
			t.Errorf("%s: %d, want %d", ref, got, want)
		}
	}
}
