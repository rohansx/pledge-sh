package authreport

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func b64len(n int) int { return base64.RawURLEncoding.EncodedLen(n) }

// The signature sizes are fixed by FIPS 204; the token sizes follow from
// them. Every size below is computed from a token that was really signed.
func TestMeasuredTokenSizes(t *testing.T) {
	sizes, err := Measure(nil)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]TokenSize{}
	for _, s := range sizes {
		by[s.Alg] = s
	}
	wantSig := map[string]int{"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627, "ES256": 64, "ES384": 96, "RS256": 384, "EdDSA": 64}
	payload, _ := json.Marshal(RepresentativeClaims())
	for alg, sig := range wantSig {
		s, ok := by[alg]
		if !ok {
			t.Fatalf("no measurement for %s", alg)
		}
		if s.SignatureBytes != sig {
			t.Errorf("%s signature = %d bytes, want %d", alg, s.SignatureBytes, sig)
		}
		header, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": KeyID})
		want := b64len(len(header)) + 1 + b64len(len(payload)) + 1 + b64len(sig)
		if s.TokenBytes != want {
			t.Errorf("%s token = %d bytes, want %d", alg, s.TokenBytes, want)
		}
		if !s.Verified {
			t.Errorf("%s token was not verified after signing", alg)
		}
	}
	// Exact figures for the representative claim set, so a change to it is
	// a deliberate one.
	exact := map[string]int{"ML-DSA-44": 3915, "ML-DSA-65": 5100, "ML-DSA-87": 6858, "ES256": 769, "ES384": 811, "RS256": 1195, "EdDSA": 769}
	for alg, want := range exact {
		if by[alg].TokenBytes != want {
			t.Errorf("%s token = %d bytes, recorded figure is %d", alg, by[alg].TokenBytes, want)
		}
	}
	if !by["ML-DSA-44"].FitsCookie || by["ML-DSA-65"].FitsCookie || by["ML-DSA-87"].FitsCookie {
		t.Errorf("cookie fit: 44=%v 65=%v 87=%v", by["ML-DSA-44"].FitsCookie, by["ML-DSA-65"].FitsCookie, by["ML-DSA-87"].FitsCookie)
	}
	if !by["ML-DSA-87"].FitsHeader || by["RS256"].KeyBits != 3072 {
		t.Errorf("%+v %+v", by["ML-DSA-87"], by["RS256"])
	}
	// An ML-DSA-65 signature alone is over the cookie limit once encoded.
	if b64len(3309) <= CookieLimit {
		t.Fatal("arithmetic")
	}
}

func TestMeasureCallerClaims(t *testing.T) {
	small := map[string]any{"sub": "u1"}
	sizes, err := Measure(small)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sizes {
		if s.Alg != "ML-DSA-44" {
			continue
		}
		header := `{"alg":"ML-DSA-44","kid":"` + KeyID + `","typ":"JWT"}`
		want := b64len(len(header)) + 1 + b64len(len(`{"sub":"u1"}`)) + 1 + b64len(2420)
		if s.TokenBytes != want {
			t.Fatalf("token = %d, want %d", s.TokenBytes, want)
		}
	}
	// A large claim set pushes even ML-DSA-44 over the cookie limit.
	big := map[string]any{"sub": "u1", "groups": strings.Repeat("engineering,", 80)}
	sizes, _ = Measure(big)
	for _, s := range sizes {
		if s.Alg == "ML-DSA-44" && s.FitsCookie {
			t.Fatalf("ML-DSA-44 with %d payload bytes reported as fitting a cookie (%d)", s.PayloadBytes, s.TokenBytes)
		}
	}
}

func TestBuildTokenShape(t *testing.T) {
	tok, sig, err := BuildToken("ML-DSA-65", map[string]any{"sub": "u1"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || sig != 3309 {
		t.Fatalf("%d parts, %d signature bytes", len(parts), sig)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]string
	if json.Unmarshal(raw, &h) != nil || h["alg"] != "ML-DSA-65" || h["typ"] != "JWT" {
		t.Fatalf("header %s", raw)
	}
	if rawSig, _ := base64.RawURLEncoding.DecodeString(parts[2]); len(rawSig) != 3309 {
		t.Fatalf("decoded signature %d", len(rawSig))
	}
	if _, _, err := BuildToken("HS256", nil); err == nil {
		t.Fatal("HS256 is not measured: it is symmetric and out of scope")
	}
}
