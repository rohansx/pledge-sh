package authreport

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
)

func ep(kind, key string, extra ...string) finding.Endpoint {
	e := finding.Endpoint{ID: "ep_x", Layer: Layer, File: "f", Line: 3, Name: "n", Attrs: map[string]string{AttrKind: kind, AttrKey: key}}
	for i := 0; i+1 < len(extra); i += 2 {
		e.Attrs[extra[i]] = extra[i+1]
	}
	return e
}

func TestClassify(t *testing.T) {
	Register()
	def := policy.Default()
	broad, _ := policy.Parse([]byte("version: 1\nbaseline: assume-all-classical\n"))
	target, _ := policy.Parse([]byte("version: 1\nauthentication:\n  mode: target\n"))
	cases := []struct {
		name   string
		ep     finding.Endpoint
		pol    *policy.Policy
		code   finding.Code
		status finding.Status
	}{
		{"ca on P-256", ep(KindCA, "P-256"), def, finding.CAKeyClassical, finding.StatusFixable},
		{"leaf on RSA-2048", ep(KindLeaf, "RSA-2048"), def, finding.CertKeyClassical, finding.StatusFixable},
		{"leaf on Ed25519", ep(KindLeaf, "Ed25519"), def, finding.CertKeyClassical, finding.StatusFixable},
		{"ca on P-384", ep(KindCA, "P-384"), def, finding.AuthStopgap, finding.StatusRecorded},
		{"ca on RSA-4096", ep(KindCA, "RSA-4096"), def, finding.AuthStopgap, finding.StatusRecorded},
		{"P-384 under the broad baseline", ep(KindCA, "P-384"), broad, finding.CAKeyClassical, finding.StatusFixable},
		{"P-384 in target mode", ep(KindCA, "P-384"), target, finding.AuthStopgap, finding.StatusFixable},
		{"ml-dsa", ep(KindLeaf, "ML-DSA-65"), def, finding.AuthReady, finding.StatusReady},
		{"public", ep(KindLeaf, "RSA-2048", AttrPublic, "ACME issuer letsencrypt"), def, finding.PublicCert, finding.StatusBlocked},
		{"committed certificate", ep(KindLeaf, "RSA-2048", AttrReportOnly, "must be re-issued"), def, finding.CertKeyClassical, finding.StatusBlocked},
		{"committed stopgap certificate", ep(KindLeaf, "RSA-4096", AttrReportOnly, "must be re-issued"), def, finding.AuthStopgap, finding.StatusRecorded},
		{"unknown key", ep(KindLeaf, "", AttrKeyUnknown, "set by a variable"), def, finding.CertKeyClassical, finding.StatusUnverified},
		{"jwt ES256", ep(KindToken, "P-256", AttrAlg, "ES256", AttrLibrary, "jsonwebtoken"), def, finding.JWTAlgClassical, finding.StatusBlocked},
		{"jwt EdDSA", ep(KindToken, "Ed25519", AttrAlg, "EdDSA", AttrLibrary, "PyJWT"), def, finding.JWTAlgClassical, finding.StatusBlocked},
		{"jwt RS256, size unknown", ep(KindToken, "", AttrAlg, "RS256", AttrLibrary, "golang-jwt"), def, finding.JWTAlgClassical, finding.StatusBlocked},
		{"jwt RS256 with a 2048-bit key", ep(KindToken, "RSA-2048", AttrAlg, "RS256"), def, finding.JWTAlgClassical, finding.StatusBlocked},
		{"jwt RS256 with a 3072-bit key", ep(KindToken, "RSA-3072", AttrAlg, "RS256"), def, finding.AuthStopgap, finding.StatusRecorded},
		{"jwt ES384", ep(KindToken, "P-384", AttrAlg, "ES384"), def, finding.AuthStopgap, finding.StatusRecorded},
		{"jwt ML-DSA", ep(KindToken, "ML-DSA-65", AttrAlg, "ML-DSA-65"), def, finding.AuthReady, finding.StatusReady},
	}
	for _, c := range cases {
		f := finding.ClassifyAny(c.ep, c.pol, policy.KX{})
		if f.Code != c.code || f.Status != c.status {
			t.Errorf("%s: %s/%s, want %s/%s (%s)", c.name, f.Code, f.Status, c.code, c.status, f.Message)
		}
		if f.Status == finding.StatusBlocked && f.Blocker == "" {
			t.Errorf("%s: blocked without a reason", c.name)
		}
	}
	f := Classify(ep(KindToken, "", AttrAlg, "RS256", AttrLibrary, "golang-jwt"), def, policy.KX{})
	if !strings.Contains(f.Message, "key size is not visible") {
		t.Errorf("RS256 must say the key size is unknown: %s", f.Message)
	}
	for _, want := range []string{"golang-jwt cannot sign ML-DSA", "5,100 bytes", "4,096-byte cookie limit", "ES384", "3072-bit"} {
		if !strings.Contains(f.Blocker, want) {
			t.Errorf("blocker lacks %q:\n%s", want, f.Blocker)
		}
	}
}

func TestReport(t *testing.T) {
	sites := []finding.Endpoint{
		ep(KindToken, "P-256", AttrAlg, "ES256", AttrLibrary, "jsonwebtoken", AttrLanguage, "node", AttrRole, "sign"),
		ep(KindToken, "", AttrAlg, "RS256", AttrLibrary, "some-new-lib", AttrLanguage, "go", AttrRole, "sign"),
	}
	hs := []finding.Endpoint{ep(KindToken, "", AttrAlg, "HS256", AttrLibrary, "PyJWT", AttrLanguage, "python", AttrRole, "sign")}
	rep, err := Build("acme/shop", sites, hs, policy.Default(), map[string]any{"sub": "u1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Sites) != 2 || len(rep.OutOfScope) != 1 || rep.OutOfScope[0].Class != "not-in-scope" || rep.OutOfScope[0].Code != "" {
		t.Fatalf("%+v", rep)
	}
	if rep.Sites[0].Support.MLDSA != No || rep.Sites[1].Support.MLDSA != Unknown {
		t.Fatalf("support: %+v %+v", rep.Sites[0].Support, rep.Sites[1].Support)
	}
	if rep.Sites[1].Note == "" {
		t.Fatal("an RSA site must say its key size is unknown")
	}
	md := rep.Markdown()
	for _, want := range []string{"# Token signing: blocker report for acme/shop", "jsonwebtoken (node) cannot sign or verify ML-DSA",
		"some-new-lib (go): ML-DSA support is unknown", "| ML-DSA-65 | target | 3,309 | 5,100 | does not fit | fits |",
		"| ML-DSA-44 | target | 2,420 | 3,915 | fits | fits |", "| RS256 (3072-bit key) | stopgap | 384 | 1,195 | fits | fits |",
		"Your claim set (12 bytes of JSON)", "Authorization header", "session reference", "ES384 (ECDSA on P-384)", "Recorded, not in scope", MatrixChecked} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	js, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(js, &back); err != nil || len(back.Sizes) != len(MeasuredAlgs) || back.CookieLimit != 4096 || len(back.CallerSizes) == 0 {
		t.Fatalf("json round trip: %v", err)
	}
}

// Every row of the matrix states where it comes from; a "no" or "yes"
// without a source is a guess.
func TestMatrixHasSources(t *testing.T) {
	for _, l := range Matrix {
		if l.MLDSA != Unknown && (l.Source == "" || l.Checked == "") {
			t.Errorf("%s: %s without a source and date", l.Library, l.MLDSA)
		}
	}
	if Lookup("never-heard-of-it").MLDSA != Unknown {
		t.Fatal("an unlisted library is unknown")
	}
}
