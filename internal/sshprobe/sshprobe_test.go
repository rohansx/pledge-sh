package sshprobe

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"strings"
	"testing"
)

// replay plays back bytes captured from a real sshd and discards writes.
type replay struct{ r *bytes.Reader }

func (p *replay) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *replay) Write(b []byte) (int, error) { return len(b), nil }

// The fixtures are the first flight (banner and KEXINIT) of real servers,
// captured with a raw socket from containers running the distribution or
// source build named in the file name. No Go SSH code produced them.
func fixture(t *testing.T, name string) *replay {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.Join(strings.Fields(string(data)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return &replay{bytes.NewReader(raw)}
}

var modern = []string{KexMLKEM768X25519, KexSNTRUP761X25519, KexSNTRUP761X25519O, KexCurve25519, "ext-info-c", "kex-strict-c-v00@openssh.com"}

func TestFixtureOpenSSH106(t *testing.T) {
	res, err := Run(fixture(t, "openssh-10.6p2-default.hex"), Spec{Kex: modern, HostKey: []string{HostKeyMLDSA44Ed25519, "ssh-ed25519"}, NoExchange: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Banner != "SSH-2.0-OpenSSH_10.6" || res.Software != "OpenSSH_10.6" || res.Version != "10.6" {
		t.Errorf("banner %q software %q version %q", res.Banner, res.Software, res.Version)
	}
	wantKex := "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,ext-info-s,kex-strict-s-v00@openssh.com"
	if got := strings.Join(res.ServerKex, ","); got != wantKex {
		t.Errorf("server kex\n got %s\nwant %s", got, wantKex)
	}
	if got := strings.Join(res.ServerHostKey, ","); got != "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519,ssh-mldsa44-ed25519" {
		t.Errorf("server host key algorithms: %s", got)
	}
	if res.Outcome != Negotiated || res.Kex != KexMLKEM768X25519 || res.HostKey != HostKeyMLDSA44Ed25519 || !res.StrictKex {
		t.Errorf("%s kex=%q hostkey=%q strict=%v", res.Outcome, res.Kex, res.HostKey, res.StrictKex)
	}
}

func TestFixtureOpenSSH102HasNoHybridHostKey(t *testing.T) {
	res, err := Run(fixture(t, "openssh-10.2p1-default.hex"), Spec{Kex: modern, HostKey: []string{HostKeyMLDSA44Ed25519}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "10.2p1" || !res.OffersKex(KexMLKEM768X25519) || res.OffersHostKey(HostKeyMLDSA44Ed25519) {
		t.Errorf("version %q kex %v hostkey %v", res.Version, res.ServerKex, res.ServerHostKey)
	}
	if res.Outcome != NoMatch || res.Reason != "no matching host key algorithm" || res.Kex != "" {
		t.Errorf("%s %q", res.Outcome, res.Reason)
	}
}

func TestFixtureOpenSSH96HasNoMLKEM(t *testing.T) {
	res, err := Run(fixture(t, "openssh-9.6p1-default.hex"), Spec{Kex: modern, HostKey: []string{"ssh-ed25519"}, NoExchange: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "9.6p1" || res.OffersKex(KexMLKEM768X25519) {
		t.Errorf("version %q kex %v", res.Version, res.ServerKex)
	}
	// 9.6 knows the earlier hybrid only under its @openssh.com name.
	if res.Outcome != Negotiated || res.Kex != KexSNTRUP761X25519O {
		t.Errorf("%s %q", res.Outcome, res.Kex)
	}
	// A client that insists on ML-KEM is refused.
	res, err = Run(fixture(t, "openssh-9.6p1-default.hex"), Spec{Kex: []string{KexMLKEM768X25519, "ext-info-c"}, HostKey: []string{"ssh-ed25519"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != NoMatch || res.Reason != "no matching key exchange method" {
		t.Errorf("%s %q", res.Outcome, res.Reason)
	}
}

func TestNegotiateFollowsClientOrderAndSkipsSignalling(t *testing.T) {
	server := []string{"curve25519-sha256", "mlkem768x25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com", "ext-info-c"}
	if got, ok := Negotiate([]string{"ext-info-c", "mlkem768x25519-sha256", "curve25519-sha256"}, server); !ok || got != "mlkem768x25519-sha256" {
		t.Errorf("got %q %v", got, ok)
	}
	if got, ok := Negotiate([]string{"curve25519-sha256", "mlkem768x25519-sha256"}, server); !ok || got != "curve25519-sha256" {
		t.Errorf("the client's order decides: got %q %v", got, ok)
	}
	if _, ok := Negotiate([]string{"ext-info-c", "kex-strict-c-v00@openssh.com"}, server); ok {
		t.Error("signalling names must never be negotiated")
	}
}

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		banner, software, version string
		major, minor              int
	}{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", "OpenSSH_9.6p1", "9.6p1", 9, 6},
		{"SSH-2.0-OpenSSH_10.6", "OpenSSH_10.6", "10.6", 10, 6},
		{"SSH-2.0-dropbear_2022.83", "dropbear_2022.83", "", 0, 0},
	} {
		s, v := ParseBanner(c.banner)
		if s != c.software || v != c.version {
			t.Errorf("%s: %q %q", c.banner, s, v)
		}
		if maj, min, ok := OpenSSHVersion(v); ok != (c.version != "") || maj != c.major || min != c.minor {
			t.Errorf("%s: %d.%d %v", c.banner, maj, min, ok)
		}
	}
	if ok, known := AtLeast("10.2p1", 10, 6); ok || !known {
		t.Error("10.2 is older than 10.6")
	}
	if ok, known := AtLeast("10.6p2", 9, 9); !ok || !known {
		t.Error("10.6 is newer than 9.9")
	}
	if _, known := AtLeast("", 9, 9); known {
		t.Error("an empty version is unknown, not old")
	}
}

// fakeServer is a hand-written SSH server side for the first flight: banner,
// KEXINIT, and a curve25519-sha256 reply signed with an Ed25519 host key. It
// exercises the probe's exchange hash and signature check without Docker.
func fakeServer(t *testing.T, kex, hostKeyAlgs []string, corrupt bool) (addr string, hostPub ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				banner := "SSH-2.0-OpenSSH_10.6p2 handmade"
				io.WriteString(conn, "a line before the banner is allowed\r\n"+banner+"\r\n")
				br := bufio.NewReader(conn)
				clientBanner, err := readLine(br, 255)
				if err != nil {
					return
				}
				b := &builder{}
				b.u8(msgKexInit)
				b.raw(make([]byte, 16))
				b.nameList(kex)
				b.nameList(hostKeyAlgs)
				for i := 0; i < 2; i++ {
					b.nameList(defaultCiphers)
				}
				for i := 0; i < 2; i++ {
					b.nameList(defaultMACs)
				}
				for i := 0; i < 2; i++ {
					b.nameList(defaultComp)
				}
				b.nameList(nil)
				b.nameList(nil)
				b.u8(0)
				b.u32(0)
				serverInit := b.b
				// An ignorable message first: the probe must skip it.
				writePacket(conn, []byte{msgIgnore, 0, 0, 0, 0})
				writePacket(conn, serverInit)
				clientInit, err := readPacket(br)
				if err != nil {
					return
				}
				lists, _ := parseKexInit(clientInit)
				if k, ok := Negotiate(lists[0], kex); !ok || k != KexCurve25519 {
					return // like sshd: close without a word
				}
				msg, err := readPacket(br)
				if err != nil || msg[0] != msgKexECDHInit {
					return
				}
				qc := (&parser{b: msg[1:]}).str()
				eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
				peer, err := ecdh.X25519().NewPublicKey(qc)
				if err != nil {
					return
				}
				k, _ := eph.ECDH(peer)
				ks := &builder{}
				ks.str([]byte("ssh-ed25519"))
				ks.str(pub)
				hb := &builder{}
				hb.str([]byte(clientBanner))
				hb.str([]byte(banner))
				hb.str(clientInit)
				hb.str(serverInit)
				hb.str(ks.b)
				hb.str(qc)
				hb.str(eph.PublicKey().Bytes())
				hb.mpint(k)
				h := sha256.Sum256(hb.b)
				sig := ed25519.Sign(priv, h[:])
				if corrupt {
					sig[0] ^= 1
				}
				sb := &builder{}
				sb.str([]byte("ssh-ed25519"))
				sb.str(sig)
				r := &builder{}
				r.u8(msgKexECDHReply)
				r.str(ks.b)
				r.str(eph.PublicKey().Bytes())
				r.str(sb.b)
				writePacket(conn, r.b)
				writePacket(conn, []byte{msgNewKeys})
				io.Copy(io.Discard, br)
			}()
		}
	}()
	return ln.Addr().String(), pub
}

func TestExchangeReadsAndVerifiesTheHostKey(t *testing.T) {
	addr, pub := fakeServer(t, []string{KexCurve25519, "ext-info-s"}, []string{"ssh-ed25519"}, false)
	res, err := Probe(addr, Spec{Kex: []string{KexMLKEM768X25519, KexCurve25519}, HostKey: []string{HostKeyMLDSA44Ed25519, "ssh-ed25519"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != Negotiated || res.Kex != KexCurve25519 || res.HostKey != "ssh-ed25519" {
		t.Fatalf("%s %s %s\n%s", res.Outcome, res.Kex, res.HostKey, res.Transcript)
	}
	if !res.Exchanged || !res.SignatureChecked || !res.SignatureOK || !res.NewKeys {
		t.Fatalf("exchanged=%v checked=%v ok=%v newkeys=%v\n%s", res.Exchanged, res.SignatureChecked, res.SignatureOK, res.NewKeys, res.Transcript)
	}
	kb := &builder{}
	kb.str([]byte("ssh-ed25519"))
	kb.str(pub)
	if res.HostKeyType != "ssh-ed25519" || res.Fingerprint != Fingerprint(kb.b) || !strings.HasPrefix(res.Fingerprint, "SHA256:") {
		t.Errorf("host key %s %s", res.HostKeyType, res.Fingerprint)
	}
	if res.Version != "10.6p2" {
		t.Errorf("version %q", res.Version)
	}
}

func TestBadHostSignatureIsReported(t *testing.T) {
	addr, _ := fakeServer(t, []string{KexCurve25519}, []string{"ssh-ed25519"}, true)
	res, err := Probe(addr, Spec{Kex: []string{KexCurve25519}, HostKey: []string{"ssh-ed25519"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Exchanged || !res.SignatureChecked || res.SignatureOK {
		t.Fatalf("a wrong signature must not verify: %+v", res)
	}
}

func TestServerThatHangsUpIsNotNegotiated(t *testing.T) {
	// The fake server only speaks curve25519; it advertises mlkem but closes
	// when the client picks it, like a server whose list lies.
	addr, _ := fakeServer(t, []string{KexMLKEM768X25519, KexCurve25519}, []string{"ssh-ed25519"}, false)
	res, err := Probe(addr, Spec{Kex: []string{KexMLKEM768X25519}, HostKey: []string{"ssh-ed25519"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != Disconnected || res.Exchanged {
		t.Fatalf("%s exchanged=%v\n%s", res.Outcome, res.Exchanged, res.Transcript)
	}
}

func TestClassicalOnlyClientIsRefused(t *testing.T) {
	addr, _ := fakeServer(t, []string{KexMLKEM768X25519}, []string{"ssh-ed25519"}, false)
	res, err := Probe(addr, Spec{Kex: []string{KexCurve25519, "ecdh-sha2-nistp256"}, HostKey: []string{"ssh-ed25519"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != NoMatch || res.Summary() != "refused" {
		t.Fatalf("%s", res.Outcome)
	}
}

func TestParseAuthorizedKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	kb := &builder{}
	kb.str([]byte("ssh-ed25519"))
	kb.str(pub)
	line := `command="/bin/true",no-pty ssh-ed25519 ` + b64(kb.b) + " deploy@ci"
	k, comment, err := ParseAuthorizedKey(line)
	if err != nil || k.Type != "ssh-ed25519" || k.Algorithm() != "Ed25519" || comment != "deploy@ci" || k.PostQuantum() {
		t.Fatalf("%+v %q %v", k, comment, err)
	}
	if _, _, err := ParseAuthorizedKey("# a comment"); err == nil {
		t.Error("a comment is not a key")
	}
	if _, _, err := ParseAuthorizedKey("ssh-ed25519 notbase64!"); err == nil {
		t.Error("garbage is not a key")
	}
}
