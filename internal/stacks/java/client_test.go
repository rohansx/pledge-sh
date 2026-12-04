package java

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/verify"
)

// outboundAt returns the outbound endpoint at file:line.
func outboundAt(t *testing.T, dir, file string, line int) finding.Endpoint {
	t.Helper()
	for _, e := range detect(t, dir) {
		if e.File == file && e.Line == line && e.Direction == finding.Outbound {
			return e
		}
	}
	t.Fatalf("no outbound endpoint at %s:%d (found %v)", file, line, where(detect(t, dir)))
	return finding.Endpoint{}
}

// life-assistant sets jdk.tls.namedGroups in main, before Spring starts, so
// that a partner service stops dropping its ClientHello. The service has no
// server.ssl and opens HTTPS connections through java.net.http.HttpClient.
func TestDetectOutboundLifeAssistant(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.LifeAssistant)
	e := outboundAt(t, dir, "life-api/src/main/java/com/lifeassistant/api/LifeApplication.java", 20)
	if !reflect.DeepEqual(e.Groups, []string{"X25519", "P-256", "P-384"}) || e.Attrs["base_image"] != "${MIRROR}library/eclipse-temurin:21-jre" || e.StackVersion != "21" {
		t.Fatalf("%+v", e)
	}
	if c := finding.Classify(e, aligned()).Code; c != finding.LibTooOld {
		t.Errorf("classified %s: JDK 21 has no ML-KEM", c)
	}
	if !strings.Contains(e.Attrs["direction"], "nothing in it serves TLS") {
		t.Errorf("direction %q", e.Attrs["direction"])
	}
	rigs, err := Stack{}.Rig(repo.Open(dir), e)
	if err != nil {
		t.Fatal(err)
	}
	rig := rigs[0]
	want := []string{"java", "-Djdk.tls.namedGroups=x25519,secp256r1,secp384r1", "/pledge/PledgeClient.java"}
	if rig.Client == nil || !reflect.DeepEqual(rig.Client.Connect, want) || rig.Image != "eclipse-temurin:21" || rig.Port != 0 {
		t.Fatalf("rig image %s client %+v", rig.Image, rig.Client)
	}
	if !strings.Contains(rig.Notes[0], "JDK build of ${MIRROR}library/eclipse-temurin:21-jre") || !strings.Contains(rig.Notes[0], "no server the application talks to was contacted") {
		t.Errorf("notes %q", rig.Notes)
	}
}

// dokopp passes the flag in its NAIS manifest; its only TLS is the IBM MQ
// client, built on SSLSocketFactory.getDefault().
func TestDetectOutboundDokopp(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.NavDokopp)
	e := outboundAt(t, dir, "nais/naiserator.yaml", 20)
	if !reflect.DeepEqual(e.Groups, []string{"P-256", "P-384", "X25519"}) || e.StackVersion != "25" || !strings.Contains(e.Attrs["direction"], "opens TLS connections") {
		t.Fatalf("%+v", e)
	}
	if c := finding.Classify(e, aligned()).Code; c != finding.ClientPinned {
		t.Errorf("classified %s", c)
	}
	// NAV's JRE image has no compiler and no JDK twin is known.
	if _, err := (Stack{}).Rig(repo.Open(dir), e); !isNoRig(err) || !strings.Contains(err.Error(), "JRE") {
		t.Errorf("want no rig for NAV's JRE image, got %v", err)
	}
}

// epa-ps-sim installs the BouncyCastle JSSE provider: a JDK client would
// not show what its connections offer, so there is no rig.
func TestEpaPsSimHasNoClientRig(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.EpaPsSim)
	e := outboundAt(t, dir, "epa-ps-sim-app/src/main/java/de/gematik/epa/ps/EpaPsSimApplication.java", 49)
	if !strings.Contains(e.Attrs["jsse_provider"], "BouncyCastle JSSE") {
		t.Fatalf("attrs %v", e.Attrs)
	}
	_, err := Stack{}.Rig(repo.Open(dir), e)
	if !isNoRig(err) || !strings.Contains(err.Error(), "SunJSSE") {
		t.Errorf("want no rig naming the provider, got %v", err)
	}
}

func TestDetectOutboundSynthetic(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"src/main/java/app/Client.java": `package app;
import javax.net.ssl.*;
class Client {
    SSLSocket open(String host) throws Exception {
        SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket(host, 443);
        SSLParameters p = s.getSSLParameters();
        p.setNamedGroups(new String[] {"x25519", "secp256r1"});
        s.setSSLParameters(p);
        return s;
    }
}
`,
		"src/main/java/app/Server.java": `package app;
import javax.net.ssl.*;
class Server {
    void serve(SSLServerSocket l, SSLParameters p) {
        p.setNamedGroups(new String[] {"secp384r1"});
        l.setSSLParameters(p);
    }
}
`,
		"src/main/resources/application.yml": "server:\n  port: 8080\n  ssl:\n    enabled: false\n",
		"run.sh":                             "exec java -Djdk.tls.namedGroups=secp256r1 -Djdk.tls.client.protocols=TLSv1.2 -jar app.jar\n",
	})
	by := map[string]finding.Endpoint{}
	for _, e := range detect(t, dir) {
		by[e.File+":"+string(e.Direction)] = e
	}
	if c := by["src/main/java/app/Client.java:outbound"]; !reflect.DeepEqual(c.Groups, []string{"X25519", "P-256"}) {
		t.Errorf("client setNamedGroups %+v", c)
	}
	if s, ok := by["src/main/java/app/Server.java:"]; !ok || s.Attrs["direction"] == "" {
		t.Errorf("a server file's setNamedGroups has no direction: %v", by)
	}
	// The flag is listed inbound and outbound; the outbound side is bounded
	// by jdk.tls.client.protocols, which leaves TLS 1.3 out.
	in, out := by["run.sh:inbound"], by["run.sh:outbound"]
	if in.ID == "" || out.ID == "" || out.TLS13 || out.MinTLS != "TLSv1.2" || !in.TLS13 {
		t.Fatalf("inbound %+v\noutbound %+v", in, out)
	}
	// The recipe adds TLS 1.3 to the client protocols of the outbound side.
	ch, err := Stack{}.Fix(repo.Open(dir), out, aligned(), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "run.sh"); !strings.Contains(got, "-Djdk.tls.namedGroups=X25519MLKEM768,secp384r1 -Djdk.tls.client.protocols=TLSv1.2,TLSv1.3 ") {
		t.Errorf("run.sh:\n%s", got)
	}
	if !strings.Contains(strings.Join(ch.Notes, "\n"), stack.OutboundNote) {
		t.Errorf("notes %q", ch.Notes)
	}
}

func obs(rep *harness.Report, id string) string {
	tt, _ := rep.Test(id)
	return tt.Observed
}

// What a JSSE client offers on Temurin 21, 25 and 27, read from the
// ClientHello it sends to the client suite's test servers. The expected
// values were written before the first run; where a run disagreed, the
// comment says so.
//
// First run: four of seven disagreed, all on C2. The prediction was one key
// share for each list; JSSE sends a key share for each of the first two
// groups it offers (X25519 and P-256 by default on 21, the hybrid and P-384
// with the profile's list on 25 and 27), and only one when it offers one
// group. The entries below record what was measured.
func TestMeasuredJSSEClient(t *testing.T) {
	needDocker(t)
	for _, c := range []struct {
		image, groups string
		offersPrefix  string // the start of C5's observed list
		shares, c1    string
	}{
		{image: "eclipse-temurin:21", offersPrefix: "X25519, P-256, P-384", shares: "key share X25519, P-256, no retry", c1: "X25519"},
		{image: "eclipse-temurin:25", offersPrefix: "X25519MLKEM768, X25519, P-256", shares: "key share X25519MLKEM768, X25519, no retry", c1: "X25519MLKEM768"},
		{image: "eclipse-temurin:27", offersPrefix: "X25519MLKEM768, X25519, P-256", shares: "key share X25519MLKEM768, X25519, no retry", c1: "X25519MLKEM768"},
		{image: "eclipse-temurin:21", groups: "X25519MLKEM768,secp384r1", offersPrefix: "P-384", shares: "key share P-384, no retry", c1: "P-384"},
		{image: "eclipse-temurin:25", groups: "X25519MLKEM768,secp384r1", offersPrefix: "X25519MLKEM768, P-384", shares: "key share X25519MLKEM768, P-384, no retry", c1: "X25519MLKEM768"},
		{image: "eclipse-temurin:27", groups: "X25519MLKEM768,secp384r1", offersPrefix: "X25519MLKEM768, P-384", shares: "key share X25519MLKEM768, P-384, no retry", c1: "X25519MLKEM768"},
		{image: "eclipse-temurin:27", groups: "x25519,secp256r1,secp384r1", offersPrefix: "X25519, P-256, P-384", shares: "key share X25519, P-256, no retry", c1: "X25519"},
	} {
		name := c.image + " " + c.groups
		t.Run(name, func(t *testing.T) {
			run := "exec java -jar app.jar\n"
			if c.groups != "" {
				run = "exec java -Djdk.tls.namedGroups=" + c.groups + " -jar app.jar\n"
			}
			dir := writeTree(t, map[string]string{"run.sh": run, "src/main/java/app/Call.java": "class Call { Object c = java.net.http.HttpClient.newHttpClient(); }\n"})
			var ep finding.Endpoint
			for _, e := range detect(t, dir) {
				if e.Direction == finding.Outbound {
					ep = e
				}
			}
			if ep.ID == "" {
				// No flag: the JDK defaults, judged through an endpoint with the same image.
				dir = writeTree(t, map[string]string{"run.sh": "exec java -Djdk.tls.namedGroups=x25519 -jar app.jar\n", "src/main/java/app/Call.java": "class Call { Object c = java.net.http.HttpClient.newHttpClient(); }\n"})
				for _, e := range detect(t, dir) {
					if e.Direction == finding.Outbound {
						ep = e
					}
				}
			}
			ep.Attrs["test_image"] = c.image
			rigs, err := Stack{}.Rig(repo.Open(dir), ep)
			if err != nil {
				t.Fatal(err)
			}
			rig := rigs[0]
			if c.groups == "" {
				rig.Client.Connect = []string{"java", "/pledge/PledgeClient.java"}
			}
			kx, _ := policy.ProfileKX(policy.Aligned)
			sess, err := verify.NewSession(&sandbox.Docker{})
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			res, err := sess.Run(context.Background(), dir, rig, verify.Options{KX: kx})
			if err != nil {
				t.Fatal(err)
			}
			rep := res.Report
			var parts []string
			for _, tt := range rep.Tests {
				parts = append(parts, tt.ID+"="+tt.Observed)
			}
			t.Logf("%s (%s): %s", c.image, res.Live.Raw, strings.Join(parts, " | "))
			if got := obs(rep, "C5"); !strings.HasPrefix(got, c.offersPrefix) {
				t.Errorf("offers %s, expected it to start with %s", got, c.offersPrefix)
			}
			if got := obs(rep, "C2"); got != c.shares {
				t.Errorf("C2 %s, expected %s", got, c.shares)
			}
			if got := obs(rep, "C1"); got != c.c1 {
				t.Errorf("C1 %s, expected %s", got, c.c1)
			}
		})
	}
}

// life-assistant on its own JDK (21): the ClientHello confirms the pin and
// the JDK has no ML-KEM; the JRE tag has no verified JDK 27 successor, so
// the outcome is a blocker and nothing changes.
func TestEngineLifeAssistant(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.LifeAssistant)
	out := engineFix(t, dir, outboundAt(t, dir, "life-api/src/main/java/com/lifeassistant/api/LifeApplication.java", 20), policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" {
		t.Fatalf("status %s blocker %q\n%s", out.Status, out.Blocker, out.Diff)
	}
	if out.Before == nil || obs(out.Before, "C1") != "X25519" || out.Finding.Code != finding.LibTooOld || !out.Finding.Confirmed {
		t.Fatalf("baseline %+v finding %s", out.Before, out.Finding.Code)
	}
	if !strings.Contains(out.Blocker, "eclipse-temurin:21-jre") {
		t.Errorf("blocker %q", out.Blocker)
	}
}

// A client on a JDK 21 base image with setNamedGroups in code: the image
// moves to the verified JDK 27 tag and the edited list passes the suite.
func TestEngineSeededClientUpgradesImage(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"Dockerfile": "FROM eclipse-temurin:21\nCOPY app.jar /app.jar\nENTRYPOINT [\"java\", \"-jar\", \"/app.jar\"]\n",
		"src/main/java/app/Client.java": `package app;
import javax.net.ssl.*;
class Client {
    SSLSocket open(String host) throws Exception {
        SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket(host, 443);
        SSLParameters p = s.getSSLParameters();
        p.setNamedGroups(new String[] {"x25519", "secp256r1"});
        s.setSSLParameters(p);
        return s;
    }
}
`,
	})
	out := engineFix(t, dir, outboundAt(t, dir, "src/main/java/app/Client.java", 7), policy.Default())
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("status %s blocker %q attempts %+v", out.Status, out.Blocker, out.Attempts)
	}
	for _, w := range []string{"+FROM eclipse-temurin:27", `p.setNamedGroups(new String[] {"X25519MLKEM768", "secp384r1"});`} {
		if !strings.Contains(out.Diff, w) {
			t.Errorf("diff lacks %q:\n%s", w, out.Diff)
		}
	}
	if b, a := obs(out.Before, "C1"), obs(out.After, "C1"); b != "X25519" || a != "X25519MLKEM768" {
		t.Errorf("C1 before %s after %s", b, a)
	}
}
