package jwt

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
)

func row(e finding.Endpoint) string {
	f := finding.ClassifyAny(e, policy.Default(), policy.KX{})
	a := e.Attrs
	key := a[authreport.AttrKey]
	if key == "" {
		key = "?"
	}
	return fmt.Sprintf("%s:%d %s %s/%s %s %s | %s %s", e.File, e.Line, a[authreport.AttrAlg], a[authreport.AttrLanguage], a[authreport.AttrLibrary], a[authreport.AttrRole], key, f.Code, f.Status)
}

func rows(eps []finding.Endpoint) []string {
	var out []string
	ids := map[string]bool{}
	for _, e := range eps {
		if ids[e.ID] || e.Layer != "auth" || e.Stack != "jwt" {
			panic("duplicate or malformed endpoint " + e.ID)
		}
		ids[e.ID] = true
		out = append(out, row(e))
	}
	sort.Strings(out)
	return out
}

func same(t *testing.T, got, want []string) {
	t.Helper()
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("sites differ.\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func detectPin(t *testing.T, p realrepo.Pin) (string, []finding.Endpoint) {
	t.Helper()
	dir := realrepo.Checkout(t, p)
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return dir, eps
}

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

// ananay/apple-auth signs Apple client secrets with jsonwebtoken and ES256.
func TestDetectNodeJsonwebtoken(t *testing.T) {
	_, eps := detectPin(t, realrepo.AppleAuthNode)
	same(t, rows(eps), []string{"src/token.js:57 ES256 node/jsonwebtoken sign P-256 | AUTH-JWT-CLASSICAL blocked"})
}

// sideshow/apns2 signs provider tokens with golang-jwt and ES256. The
// vendored copy of the library, which names every algorithm, is not a site.
func TestDetectGoES256(t *testing.T) {
	_, eps := detectPin(t, realrepo.APNS2Go)
	same(t, rows(eps), []string{"token/token.go:98 ES256 go/golang-jwt sign P-256 | AUTH-JWT-CLASSICAL blocked"})
}

// bradleyfalzon/ghinstallation signs GitHub App tokens with RS256. The key
// size is not in the code, and the finding says so. The type
// jwt.SigningMethodRSA in sign.go is not an algorithm choice.
func TestDetectGoRS256(t *testing.T) {
	_, eps := detectPin(t, realrepo.GHInstallation)
	same(t, rows(eps), []string{"appsTransport.go:62 RS256 go/golang-jwt sign ? | AUTH-JWT-CLASSICAL blocked"})
	f := finding.ClassifyAny(eps[0], policy.Default(), policy.KX{})
	if !strings.Contains(f.Message, "key size is not visible") || !strings.Contains(f.Blocker, "golang-jwt cannot sign ML-DSA") {
		t.Errorf("%s\n%s", f.Message, f.Blocker)
	}
}

// Apple's App Store library signs and verifies with PyJWT and ES256.
func TestDetectPythonPyJWT(t *testing.T) {
	_, eps := detectPin(t, realrepo.AppStorePython)
	same(t, rows(eps), []string{
		"appstoreserverlibrary/api_client.py:1713 ES256 python/PyJWT sign P-256 | AUTH-JWT-CLASSICAL blocked",
		"appstoreserverlibrary/jws_signature_creator.py:39 ES256 python/PyJWT sign P-256 | AUTH-JWT-CLASSICAL blocked",
		"appstoreserverlibrary/signed_data_verifier.py:179 ES256 python/PyJWT verify P-256 | AUTH-JWT-CLASSICAL blocked",
	})
}

// PyAPNs2 keeps its only signing site (a constant, ES256, and the call that
// reads it) in apns2/credentials.py. Until 5 December 2026 the repository
// layer refused every file named credentials.*, source code included, and
// this site was a known miss.
func TestDetectPythonConstant(t *testing.T) {
	_, eps := detectPin(t, realrepo.PyAPNs2)
	same(t, rows(eps), []string{
		"apns2/credentials.py:13 ES256 python/PyJWT constant P-256 | AUTH-JWT-CLASSICAL blocked",
	})
	hits := scanPython([]byte("import jwt\n\nDEFAULT_TOKEN_ENCRYPTION_ALGORITHM = 'ES256'\n\ndef f(k, encryption_algorithm=DEFAULT_TOKEN_ENCRYPTION_ALGORITHM):\n    return jwt.encode({}, k, algorithm=encryption_algorithm)\n"))
	if len(hits) != 1 || hits[0].role != "constant" || hits[0].alg != "ES256" || hits[0].line != 3 || hits[0].library != "PyJWT" {
		t.Fatalf("%+v", hits)
	}
}

const nodeApp = `// Tokens used to be signed with algorithm: 'RS256' (see ADR 12).
import jwt from 'jsonwebtoken'
/* algorithms: ['ES256'] was considered */
const doc = "set algorithm: 'ES512' in the options"
export const sign = (claims, key) => jwt.sign(claims, key, { algorithm: 'ES384', expiresIn: '1h' })
export const session = (claims, secret) => jwt.sign(claims, secret, { algorithm: 'HS256' })
export const verify = (token, key) => jwt.verify(token, key, { algorithms: ['ES384', 'EdDSA'] })
export const legacy = (claims, secret) => jwt.sign(claims, secret)
`

const joseApp = `import { SignJWT, jwtVerify } from 'jose'
const ALG = 'EdDSA'
export const sign = (c, k) => new SignJWT(c).setProtectedHeader({ alg: 'ES256', typ: 'JWT' }).sign(k)
`

const pyApp = `"""Issue tokens. Never use algorithm="none"."""
import jwt  # PyJWT

# jwt.encode(payload, key, algorithm="RS256") is what the old service did
def issue(payload, key):
    return jwt.encode(payload, key, algorithm="HS256")

def check(token, key):
    return jwt.decode(token, key, algorithms=["RS256", "HS256"])
`

const javaApp = `package com.example;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

class Tokens {
    // SignatureAlgorithm.HS512 was used before
    String issue(java.security.Key key) {
        return Jwts.builder().setSubject("u").signWith(key, SignatureAlgorithm.ES256).compact();
    }
    String issue2(java.security.Key key) {
        return Jwts.builder().subject("u").signWith(key, Jwts.SIG.RS256).compact();
    }
}
`

var jwks = `{"keys": [
  {"kty": "EC", "crv": "P-256", "kid": "ec-1", "use": "sig", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
  {"kty": "RSA", "kid": "rsa-2048", "alg": "RS256", "e": "AQAB", "n": "` + n2048 + `"},
  {"kty": "RSA", "kid": "rsa-3072", "alg": "PS256", "e": "AQAB", "n": "` + n3072 + `"},
  {"kty": "EC", "crv": "P-256", "kid": "private-one", "d": "should-never-be-here", "x": "a", "y": "b"},
  {"kty": "oct", "kid": "hmac", "k": "c2VjcmV0"}
]}
`

var (
	n2048 = strings.Repeat("u", 341) + "Q" // 342 base64url characters: 256 bytes
	n3072 = strings.Repeat("u", 512)       // 384 bytes
)

// Every language, with the traps: algorithm names in comments, docstrings
// and prose are not sites; HS256 is recorded but not flagged; a private JWK
// is never recorded.
func TestSyntheticTree(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"web/auth.js":                    nodeApp,
		"web/jose.mjs":                   joseApp,
		"web/unrelated.js":               "const options = { algorithm: 'ES256' } // not a JWT library\n",
		"web/auth.test.js":               nodeApp,
		"api/tokens.py":                  pyApp,
		"api/tests/test_tokens.py":       pyApp,
		"svc/Tokens.java":                javaApp,
		"svc/application.yml":            "spring:\n  security:\n    oauth2:\n      resourceserver:\n        jwt:\n          jws-algorithms: ES256 # was RS256\n          # jws-algorithms: PS512\n",
		"idp/client.json":                "{\"client_id\": \"web\", \"id_token_signed_response_alg\": \"RS256\", \"token_endpoint_auth_method\": \"none\"}\n",
		"idp/realm.json":                 "{\"realm\": \"main\", \"defaultSignatureAlgorithm\": \"ES384\"}\n",
		"idp/.well-known/jwks.json":      jwks,
		"docs/README.md":                 "Use `algorithm: 'ES256'` with jsonwebtoken.\n",
		"node_modules/jsonwebtoken/x.js": nodeApp,
	})
	in, out := Inventory(repo.Open(dir))
	same(t, rows(in), []string{
		"api/tokens.py:9 RS256 python/PyJWT verify ? | AUTH-JWT-CLASSICAL blocked",
		"idp/.well-known/jwks.json:2 ES256 config/jwks jwks P-256 | AUTH-JWT-CLASSICAL blocked",
		"idp/.well-known/jwks.json:3 RS256 config/jwks jwks RSA-2048 | AUTH-JWT-CLASSICAL blocked",
		"idp/.well-known/jwks.json:4 PS256 config/jwks jwks RSA-3072 | AUTH-STOPGAP recorded",
		"idp/client.json:1 RS256 config/oidc-config config ? | AUTH-JWT-CLASSICAL blocked",
		"idp/realm.json:1 ES384 config/keycloak config P-384 | AUTH-STOPGAP recorded",
		"svc/Tokens.java:9 ES256 java/jjwt sign P-256 | AUTH-JWT-CLASSICAL blocked",
		"svc/Tokens.java:12 RS256 java/jjwt sign ? | AUTH-JWT-CLASSICAL blocked",
		"svc/application.yml:6 ES256 config/spring-security config P-256 | AUTH-JWT-CLASSICAL blocked",
		"web/auth.js:5 ES384 node/jsonwebtoken sign P-384 | AUTH-STOPGAP recorded",
		"web/auth.js:7 ES384 node/jsonwebtoken verify P-384 | AUTH-STOPGAP recorded",
		"web/auth.js:7 EdDSA node/jsonwebtoken verify Ed25519 | AUTH-JWT-CLASSICAL blocked",
		"web/jose.mjs:2 EdDSA node/jose constant Ed25519 | AUTH-JWT-CLASSICAL blocked",
		"web/jose.mjs:3 ES256 node/jose sign P-256 | AUTH-JWT-CLASSICAL blocked",
	})
	var hs []string
	for _, e := range out {
		hs = append(hs, fmt.Sprintf("%s:%d %s", e.File, e.Line, e.Attrs[authreport.AttrAlg]))
	}
	if strings.Join(hs, " ") != "api/tokens.py:6 HS256 api/tokens.py:9 HS256 web/auth.js:6 HS256" {
		t.Errorf("HS256 is recorded as not in scope, once per site: %v", hs)
	}
	for _, e := range in {
		if strings.Contains(e.Attrs["detail"], "private-one") || strings.Contains(e.Attrs["detail"], "hmac") {
			t.Fatal("a private or symmetric JWK was recorded")
		}
	}

	rep, err := BlockerReport(repo.Open(dir), "acme/shop", policy.Default(), map[string]any{"sub": "u1", "roles": []string{"admin"}})
	if err != nil {
		t.Fatal(err)
	}
	md := rep.Markdown()
	for _, want := range []string{"Pledge found 14 place(s)", "`web/auth.js:6` (sign) | jsonwebtoken (node) | HS256 | not-in-scope",
		"jjwt (java) cannot sign or verify ML-DSA", "| jose (node) | yes |", "Key size not visible in the code",
		"| ML-DSA-65 | target | 3,309 | 5,100 | does not fit | fits |", "A ML-DSA-65 token is", "Your claim set"} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if len(rep.Sites) != 14 || len(rep.OutOfScope) != 3 || len(rep.CallerSizes) == 0 {
		t.Errorf("sites %d out of scope %d", len(rep.Sites), len(rep.OutOfScope))
	}
}

// Through the engine a signing site is blocked with the report text, and
// nothing is run or changed. A stopgap site is recorded as unverified:
// nothing was run for it either.
func TestEngineBlocksTokenSites(t *testing.T) {
	dir, eps := detectPin(t, realrepo.AppleAuthNode)
	eng := &fix.Engine{D: &sandbox.Docker{}, Log: t.Logf}
	out, err := eng.Fix(context.Background(), dir, eps[0], policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Blocked || out.Diff != "" || out.Before != nil || out.Recipe != "" || len(out.Attempts) != 0 {
		t.Fatalf("%s %+v", out.Status, out)
	}
	if out.Finding.Code != finding.JWTAlgClassical || out.Finding.Status != finding.StatusBlocked {
		t.Errorf("%s %s", out.Finding.Code, out.Finding.Status)
	}
	for _, want := range []string{"Token signing is reported, not changed automatically", "jsonwebtoken cannot sign ML-DSA today", "ML-DSA-65 token is 5,100 bytes",
		"over the 4,096-byte cookie limit", "Authorization header", "ES384", "RS256/PS256 with a 3072-bit key"} {
		if !strings.Contains(out.Blocker, want) {
			t.Errorf("blocker lacks %q:\n%s", want, out.Blocker)
		}
	}

	if !sandbox.Available() {
		t.Skip("the stopgap case creates a sandbox session")
	}
	sdir := writeTree(t, map[string]string{"auth.js": nodeApp})
	in, _ := Inventory(repo.Open(sdir))
	out, err = eng.Fix(context.Background(), sdir, in[0], policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Unverified || out.Finding.Code != finding.AuthStopgap || out.Diff != "" || !strings.Contains(out.Blocker, "Nothing is run and no signing key is read") {
		t.Fatalf("%s %s %q", out.Status, out.Finding.Code, out.Blocker)
	}
}

func TestLexerSkipsCommentsAndStrings(t *testing.T) {
	toks := lex([]byte("a // b\n/* c\n d */ e 'f' `g\nh` 1.5 x.y"), styleJS)
	var parts []string
	for _, tk := range toks {
		parts = append(parts, fmt.Sprintf("%d:%s@%d", tk.kind, tk.text, tk.line))
	}
	if got := strings.Join(parts, " "); got != "0:a@1 0:e@3 1:f@3 1:g\nh@3 2:1.5@4 0:x@4 3:.@4 0:y@4" {
		t.Fatalf("%q", got)
	}
	py := lex([]byte("x = 1 # algorithm='ES256'\n'''doc\nalgorithm=\"ES256\"'''\ny"), stylePy)
	if len(py) != 5 || py[3].kind != tString || py[4].line != 4 {
		t.Fatalf("%+v", py)
	}
}

// A constant in a module that imports no JWT library, read by one that
// does: PyGithub's Consts.DEFAULT_JWT_ALGORITHM, used in Auth.py.
func TestDetectPythonCrossFileConstant(t *testing.T) {
	_, eps := detectPin(t, realrepo.PyGithub)
	var got []string
	for _, r := range rows(eps) {
		if strings.HasPrefix(r, "github/Consts.py:") {
			got = append(got, r)
		}
	}
	same(t, got, []string{"github/Consts.py:192 RS256 python/PyJWT constant ? | AUTH-JWT-CLASSICAL blocked"})
	for _, e := range eps {
		if e.File == "github/Consts.py" && !strings.Contains(e.Attrs["detail"], "github/Auth.py:240") {
			t.Errorf("detail: %q", e.Attrs["detail"])
		}
	}
}

// Django settings read as settings.NAME by an Authlib module.
func TestDetectDjangoSettingsConstant(t *testing.T) {
	_, eps := detectPin(t, realrepo.Vas3kClub)
	var got []string
	for _, r := range rows(eps) {
		if strings.HasPrefix(r, "club/settings.py:") {
			got = append(got, r)
		}
	}
	same(t, got, []string{"club/settings.py:270 RS256 python/Authlib constant ? | AUTH-JWT-CLASSICAL blocked"})
}

// A constant nobody reads from a JWT module, and one only a test reads, are
// not sites.
func TestCrossFileNeedsAReader(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/consts.py":    "JWT_ALGORITHM = \"ES256\"\nOTHER_ALG = \"RS512\"\n",
		"app/unrelated.py": "from app.consts import OTHER_ALG\nprint(OTHER_ALG)\n",
		"app/tokens.py":    "import jwt\nfrom app.consts import JWT_ALGORITHM\n\ndef issue(p, k):\n    return jwt.encode(p, k, algorithm=JWT_ALGORITHM)\n",
	})
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	same(t, rows(eps), []string{"app/consts.py:1 ES256 python/PyJWT constant P-256 | AUTH-JWT-CLASSICAL blocked"})
}

// The same in TypeScript: WebThings Gateway's ec.JWT_ALGORITHM, defined in
// src/ec-crypto.ts and read by the jsonwebtoken model. Its test file also
// reads it and is not the reader named.
func TestDetectNodeCrossFileConstant(t *testing.T) {
	_, eps := detectPin(t, realrepo.WebThingsGateway)
	var got []string
	for _, r := range rows(eps) {
		if strings.HasPrefix(r, "src/ec-crypto.ts:") {
			got = append(got, r)
		}
	}
	same(t, got, []string{"src/ec-crypto.ts:92 ES256 node/jsonwebtoken constant P-256 | AUTH-JWT-CLASSICAL blocked"})
	for _, e := range eps {
		if e.File == "src/ec-crypto.ts" && !strings.Contains(e.Attrs["detail"], "src/models/jsonwebtoken.ts:162") {
			t.Errorf("detail: %q", e.Attrs["detail"])
		}
	}
}

// dell/omnia decides its algorithm twice: a dataclass field default and the
// default of the JWT_ALGORITHM environment variable.
func TestDetectPythonFieldAndEnvDefault(t *testing.T) {
	_, eps := detectPin(t, realrepo.DellOmnia)
	var got []string
	for _, r := range rows(eps) {
		if strings.HasPrefix(r, "src/build_stream/app/api/auth/jwt_handler.py:") {
			got = append(got, r)
		}
	}
	same(t, got, []string{
		"src/build_stream/app/api/auth/jwt_handler.py:67 RS256 python/PyJWT constant ? | AUTH-JWT-CLASSICAL blocked",
		"src/build_stream/app/api/auth/jwt_handler.py:83 RS256 python/PyJWT default ? | AUTH-JWT-CLASSICAL blocked",
	})
	for _, e := range eps {
		if e.Line == 83 && e.File == "src/build_stream/app/api/auth/jwt_handler.py" && !strings.Contains(e.Attrs["detail"], "JWT_ALGORITHM") {
			t.Errorf("detail: %q", e.Attrs["detail"])
		}
	}
}

// A pydantic settings class and a module-level environment default, each
// read from another module.
func TestCrossFileSettingsClassAndEnv(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/config.py": "import os\nfrom pydantic_settings import BaseSettings\n\nclass Settings(BaseSettings):\n    JWT_ALGORITHM: str = \"RS256\"\n    algorithm_note: str = \"none\"\n\nsettings = Settings()\nREFRESH_ALG = os.environ.get(\"REFRESH_ALG\", \"ES384\")\n",
		"app/auth.py":   "import jwt\nfrom app.config import settings, REFRESH_ALG\n\ndef issue(p, k):\n    return jwt.encode(p, k, algorithm=settings.JWT_ALGORITHM)\n\ndef refresh(p, k):\n    return jwt.encode(p, k, algorithm=REFRESH_ALG)\n",
		"app/local.py":  "def f():\n    my_alg: str = \"ES512\"\n    return my_alg\n",
	})
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	same(t, rows(eps), []string{
		"app/config.py:5 RS256 python/PyJWT constant ? | AUTH-JWT-CLASSICAL blocked",
		"app/config.py:9 ES384 python/PyJWT default P-384 | AUTH-STOPGAP recorded", // P-384 is the policy's stopgap
	})
}

// hasura-backend-plus: a config getter returns process.env.JWT_ALGORITHM ||
// 'RS256', and the jose module reads CONFIG_JWT.ALGORITHM (first on line 19).
func TestDetectNodeEnvDefaultAcrossFiles(t *testing.T) {
	_, eps := detectPin(t, realrepo.HasuraBackendPlus)
	var got []string
	for _, r := range rows(eps) {
		if strings.HasPrefix(r, "src/shared/config/authentication/jwt.ts:") {
			got = append(got, r)
		}
	}
	same(t, got, []string{"src/shared/config/authentication/jwt.ts:12 RS256 node/jose default ? | AUTH-JWT-CLASSICAL blocked"})
	for _, e := range eps {
		if e.File == "src/shared/config/authentication/jwt.ts" && (!strings.Contains(e.Attrs["detail"], "JWT_ALGORITHM") || !strings.Contains(e.Attrs["detail"], "src/shared/jwt.ts:19")) {
			t.Errorf("detail: %q", e.Attrs["detail"])
		}
	}
}

func TestNodeEnvDefaultShapes(t *testing.T) {
	src := "import jwt from 'jsonwebtoken'\n" +
		"const ALG = process.env.JWT_ALG ?? 'ES256'\n" +
		"export const cfg = { algorithm: process.env['TOKEN_ALG'] || \"RS384\" }\n" +
		"const port = process.env.PORT || '8080'\n"
	var got []string
	for _, h := range scanNode([]byte(src)) {
		got = append(got, fmt.Sprintf("%d %s %s %s", h.line, h.role, h.alg, h.note))
	}
	want := []string{
		"2 default ES256 constant ALG, default of environment variable JWT_ALG",
		"3 default RS384 constant algorithm, default of environment variable TOKEN_ALG",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s", strings.Join(got, "\n"))
	}
}

// Go: tidepool-org/shoreline sets current.Algorithm = "RS256" (and the
// previous key's) in shoreline.go, and user/token.go passes
// config.Algorithm to jwt.GetSigningMethod.
func TestDetectGoCrossFileField(t *testing.T) {
	_, eps := detectPin(t, realrepo.Shoreline)
	var got []string
	for _, r := range rows(eps) {
		if strings.HasPrefix(r, "shoreline.go:") {
			got = append(got, r)
		}
	}
	same(t, got, []string{
		"shoreline.go:72 RS256 go/golang-jwt constant ? | AUTH-JWT-CLASSICAL blocked",
		"shoreline.go:83 RS256 go/golang-jwt constant ? | AUTH-JWT-CLASSICAL blocked",
	})
	for _, e := range eps {
		if e.File == "shoreline.go" && !strings.Contains(e.Attrs["detail"], "user/token.go:98") {
			t.Errorf("detail: %q", e.Attrs["detail"])
		}
	}
}

// The Go shapes: a composite literal field, a package constant, a field
// assignment, and a viper default read by key. A name that no
// GetSigningMethod call reads is not a site.
func TestDetectGoSigningMethodSources(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"config/config.go": "package config\n\nconst TokenAlg = \"ES384\"\n\ntype JWT struct{ Alg string }\n\nvar Default = JWT{\n\tAlg: \"ES256\",\n}\n\nfunc init() {\n\tviper.SetDefault(\"jwt.algorithm\", \"RS512\")\n\tother.Algo = \"PS256\"\n}\n",
		"auth/token.go": "package auth\n\nimport \"github.com/golang-jwt/jwt/v5\"\n\nfunc a(c config.JWT) *jwt.Token { return jwt.New(jwt.GetSigningMethod(c.Alg)) }\n" +
			"func b() *jwt.Token { return jwt.New(jwt.GetSigningMethod(config.TokenAlg)) }\n" +
			"func c() *jwt.Token { return jwt.New(jwt.GetSigningMethod(viper.GetString(\"jwt.algorithm\"))) }\n",
	})
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	same(t, rows(eps), []string{
		"config/config.go:3 ES384 go/golang-jwt constant P-384 | AUTH-STOPGAP recorded",
		"config/config.go:8 ES256 go/golang-jwt constant P-256 | AUTH-JWT-CLASSICAL blocked",
		"config/config.go:12 RS512 go/golang-jwt default ? | AUTH-JWT-CLASSICAL blocked",
	})
}

// jjwt's SignatureAlgorithm.forName("RS256") names the algorithm as a string.
func TestDetectJavaForNameLiteral(t *testing.T) {
	_, eps := detectPin(t, realrepo.Domeos)
	same(t, rows(eps), []string{"src/main/java/org/domeos/framework/api/service/token/impl/TokenServiceImpl.java:249 RS256 java/jjwt sign ? | AUTH-JWT-CLASSICAL blocked"})
}

// qiwen-file signs with SignatureAlgorithm.forName(jwtProperties.getHeader().getAlg()),
// bound from jwt.header.alg = HS256 in application.properties: a symmetric
// site, recorded out of scope and traced to the reader.
func TestJavaPropertyTracedToReader(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.QiwenFile)
	in, out := Inventory(repo.Open(dir))
	if len(in) != 0 {
		t.Fatalf("in scope: %v", rows(in))
	}
	var got []finding.Endpoint
	for _, e := range out {
		if e.File == "src/main/resources/config/application.properties" {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0].Line != 120 || got[0].Attrs[authreport.AttrAlg] != "HS256" ||
		!strings.Contains(got[0].Attrs["detail"], "src/main/java/com/qiwenshare/file/component/JwtComp.java:55") {
		t.Fatalf("%+v", got)
	}
}

// The Java shapes: a field initializer read through its getter, a constant
// read by name, a nested YAML property read through a getter chain, and
// nimbus JWSAlgorithm.parse. A field nobody passes to forName or parse is
// not a site.
func TestDetectJavaAlgorithmSources(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"src/main/java/app/JwtConfig.java":   "package app;\n\npublic class JwtConfig {\n    private String alg = \"ES256\";\n    private String otherAlg = \"RS512\";\n    public String getAlg() { return alg; }\n}\n",
		"src/main/java/app/Consts.java":      "package app;\n\npublic final class Consts {\n    public static final String JWT_ALG = \"RS384\";\n}\n",
		"src/main/resources/application.yml": "server:\n  port: 8080\njwt:\n  header:\n    alg: ES384\n",
		"src/main/java/app/Tokens.java": "package app;\n\nimport io.jsonwebtoken.Jwts;\nimport io.jsonwebtoken.SignatureAlgorithm;\nimport com.nimbusds.jose.JWSAlgorithm;\n\nclass Tokens {\n" +
			"    String a(JwtConfig c, java.security.Key k) { return Jwts.builder().signWith(SignatureAlgorithm.forName(c.getAlg()), k).compact(); }\n" +
			"    JWSAlgorithm b() { return JWSAlgorithm.parse(Consts.JWT_ALG); }\n" +
			"    String c(Props p, java.security.Key k) { return Jwts.builder().signWith(SignatureAlgorithm.forName(p.getHeader().getAlg()), k).compact(); }\n" +
			"    JWSAlgorithm d() { return JWSAlgorithm.parse(\"PS256\"); }\n}\n",
	})
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	same(t, rows(eps), []string{
		"src/main/java/app/Consts.java:4 RS384 java/nimbus-jose-jwt constant ? | AUTH-JWT-CLASSICAL blocked",
		"src/main/java/app/JwtConfig.java:4 ES256 java/jjwt constant P-256 | AUTH-JWT-CLASSICAL blocked",
		"src/main/java/app/Tokens.java:11 PS256 java/nimbus-jose-jwt sign ? | AUTH-JWT-CLASSICAL blocked",
		"src/main/resources/application.yml:5 ES384 java/jjwt config P-384 | AUTH-STOPGAP recorded",
	})
}

// Environment fallbacks in Go: a local set from os.Getenv with the
// algorithm in an if, an env helper's default assigned to the field the
// call reads, and the same helper read by key. A helper default for a key
// nobody reads is not a site.
func TestDetectGoEnvFallbacks(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"config/env.go": "package config\n\nfunc getEnv(k, d string) string {\n\tif v := os.Getenv(k); v != \"\" {\n\t\treturn v\n\t}\n\treturn d\n}\n\n" +
			"func Load() *Config {\n\treturn &Config{\n\t\tSignAlg: getEnv(\"JWT_SIGN_ALG\", \"ES256\"),\n\t\tOther:   getEnv(\"OTHER_ALG\", \"RS512\"),\n\t}\n}\n\n" +
			"func init() {\n\t_ = envOr(\"JWT_KEY_ALG\", \"PS384\")\n}\n",
		"auth/token.go": "package auth\n\nimport \"github.com/golang-jwt/jwt/v5\"\n\n" +
			"func a() *jwt.Token {\n\talg := os.Getenv(\"JWT_ALG\")\n\tif alg == \"\" {\n\t\talg = \"RS256\"\n\t}\n\treturn jwt.New(jwt.GetSigningMethod(alg))\n}\n" +
			"func b(c *config.Config) *jwt.Token { return jwt.New(jwt.GetSigningMethod(c.SignAlg)) }\n" +
			"func c() *jwt.Token { return jwt.New(jwt.GetSigningMethod(os.Getenv(\"JWT_KEY_ALG\"))) }\n",
	})
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	same(t, rows(eps), []string{
		"auth/token.go:8 RS256 go/golang-jwt constant ? | AUTH-JWT-CLASSICAL blocked",
		"config/env.go:12 ES256 go/golang-jwt default P-256 | AUTH-JWT-CLASSICAL blocked",
		"config/env.go:18 PS384 go/golang-jwt default ? | AUTH-JWT-CLASSICAL blocked",
	})
}

// Go configuration files: a typed key constant read through .GetString()
// with its setDefault and its value in config.yml.example (cservice-api's
// shape), an env read whose key is set in .env.example, and a mapstructure
// field set under a jwt section in YAML. A YAML key outside a jwt section
// that only ends in the field name is not a site.
func TestDetectGoConfigFiles(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"internal/config/config.go": "package config\n\ntype K string\n\nconst (\n\tServiceJWTSigningMethod K = `service.jwt.signing_method`\n)\n\n" +
			"func init() {\n\tServiceJWTSigningMethod.setDefault(\"HS256\")\n}\n\n" +
			"type Conf struct{ TokenAlg string; SignMethod string }\n\nfunc Load() Conf {\n\treturn Conf{TokenAlg: env.GetString(\"TOKEN_ALG\")}\n}\n",
		"config.yml.example": "service:\n  jwt:\n    # Valid methods RS256, HS256\n    signing_method: RS256\n",
		".env.example":       "PORT=8080\nTOKEN_ALG=ES256\n",
		"configs/app.yaml":   "Jwt:\n  SignMethod: \"RS384\"\nOther:\n  SignMethod: PS512\n",
		"auth/token.go": "package auth\n\nimport \"github.com/golang-jwt/jwt/v5\"\n\n" +
			"func a() *jwt.Token { return jwt.New(jwt.GetSigningMethod(config.ServiceJWTSigningMethod.GetString())) }\n" +
			"func b(c config.Conf) *jwt.Token { return jwt.New(jwt.GetSigningMethod(c.TokenAlg)) }\n" +
			"func d(c config.Conf) *jwt.Token { return jwt.New(jwt.GetSigningMethod(c.SignMethod)) }\n",
	})
	in, out := Inventory(repo.Open(dir))
	same(t, rows(in), []string{
		".env.example:2 ES256 go/golang-jwt config P-256 | AUTH-JWT-CLASSICAL blocked",
		"config.yml.example:4 RS256 go/golang-jwt config ? | AUTH-JWT-CLASSICAL blocked",
		"configs/app.yaml:2 RS384 go/golang-jwt config ? | AUTH-JWT-CLASSICAL blocked",
	})
	if len(out) != 1 || out[0].File != "internal/config/config.go" || out[0].Line != 10 || !strings.Contains(out[0].Attrs["detail"], "auth/token.go:5") {
		t.Fatalf("out of scope: %+v", out)
	}
}

// TOML and JSON configuration for Go readers: a key under a TOML table
// and a nested JSON key, matched to the keys the calls read. A JSON value
// under a key no call reads is not a site.
func TestDetectGoTOMLAndJSONConfig(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"config.toml":   "title = \"svc\"\n\n[auth.jwt]\n# signing algorithm\nalgorithm = \"ES384\"\n",
		"conf/app.json": "{\n  \"server\": {\"port\": 80},\n  \"token\": {\n    \"sign_alg\": \"RS256\",\n    \"other_alg\": \"PS512\"\n  }\n}\n",
		"auth/token.go": "package auth\n\nimport \"github.com/golang-jwt/jwt/v5\"\n\n" +
			"func a() *jwt.Token { return jwt.New(jwt.GetSigningMethod(viper.GetString(\"auth.jwt.algorithm\"))) }\n" +
			"func b() *jwt.Token { return jwt.New(jwt.GetSigningMethod(viper.GetString(\"token.sign_alg\"))) }\n",
	})
	in, _ := Inventory(repo.Open(dir))
	same(t, rows(in), []string{
		"conf/app.json:4 RS256 go/golang-jwt config ? | AUTH-JWT-CLASSICAL blocked",
		"config.toml:5 ES384 go/golang-jwt config P-384 | AUTH-STOPGAP recorded",
	})
}

// Spring @Value: the default in "${key:ALG}" on the field a forName or
// parse call reads is a site, and the key itself is matched in property
// files exactly (no jwt in the key needed). A field nobody reads is not.
func TestDetectJavaValueDefaults(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"src/main/java/app/Tokens.java": "package app;\n\nimport io.jsonwebtoken.SignatureAlgorithm;\nimport org.springframework.beans.factory.annotation.Value;\n\nclass Tokens {\n" +
			"    @Value(\"${security.token.sign:ES256}\")\n    private String signAlg;\n\n" +
			"    @Value(\"${OTHER_ALG:RS512}\")\n    private String unused;\n\n" +
			"    @Value(\"${TOKEN_ALG:PS384}\") private String envAlg;\n\n" +
			"    SignatureAlgorithm a() { return SignatureAlgorithm.forName(signAlg); }\n" +
			"    SignatureAlgorithm b() { return SignatureAlgorithm.forName(this.envAlg); }\n}\n",
		"src/main/resources/application.properties": "server.port=8080\nsecurity.token.sign=RS384\n",
	})
	in, _ := Inventory(repo.Open(dir))
	same(t, rows(in), []string{
		"src/main/java/app/Tokens.java:13 PS384 java/jjwt default ? | AUTH-JWT-CLASSICAL blocked",
		"src/main/java/app/Tokens.java:7 ES256 java/jjwt default P-256 | AUTH-JWT-CLASSICAL blocked",
		"src/main/resources/application.properties:2 RS384 java/jjwt config ? | AUTH-JWT-CLASSICAL blocked",
	})
}

// Spring Security's SignatureAlgorithm.valueOf reads an @Value field
// through string calls (Restaurant-Platform's shape): the field is the
// name, not an argument of a call inside the argument.
func TestDetectJavaSpringValueOf(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"src/main/java/app/SecurityConfig.java": "package app;\n\nimport java.util.Locale;\nimport org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;\n\nclass SecurityConfig {\n" +
			"    @Value(\"${app.security.jwt.signing-algorithm:ES256}\")\n    private String jwtSigningAlgorithm;\n\n" +
			"    Object d() { return SignatureAlgorithm.valueOf(jwtSigningAlgorithm.trim().toUpperCase(Locale.ROOT)); }\n}\n",
	})
	in, _ := Inventory(repo.Open(dir))
	same(t, rows(in), []string{"src/main/java/app/SecurityConfig.java:7 ES256 java/spring-security default P-256 | AUTH-JWT-CLASSICAL blocked"})
}

// Java environment and system-property fallbacks assigned to the name a
// call reads: getOrDefault, Optional...orElse and getProperty with a
// default. A fallback on a name nobody reads is not a site.
func TestDetectJavaEnvFallbacks(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"src/main/java/app/Keys.java": "package app;\n\nimport io.jsonwebtoken.SignatureAlgorithm;\nimport java.util.Optional;\n\nclass Keys {\n" +
			"    private final String alg = System.getenv().getOrDefault(\"JWT_ALG\", \"RS256\");\n" +
			"    private static final String KEY_ALG = Optional.ofNullable(System.getenv(\"KEY_ALG\")).orElse(\"ES256\");\n" +
			"    private String propAlg = System.getProperty(\"jwt.alg\", \"RS384\");\n" +
			"    private String unused = System.getenv().getOrDefault(\"X\", \"PS512\");\n\n" +
			"    Object a() { return SignatureAlgorithm.forName(alg); }\n" +
			"    Object b() { return SignatureAlgorithm.forName(KEY_ALG); }\n" +
			"    Object c() { return SignatureAlgorithm.forName(this.propAlg); }\n}\n",
	})
	in, _ := Inventory(repo.Open(dir))
	same(t, rows(in), []string{
		"src/main/java/app/Keys.java:7 RS256 java/jjwt default ? | AUTH-JWT-CLASSICAL blocked",
		"src/main/java/app/Keys.java:8 ES256 java/jjwt default P-256 | AUTH-JWT-CLASSICAL blocked",
		"src/main/java/app/Keys.java:9 RS384 java/jjwt default ? | AUTH-JWT-CLASSICAL blocked",
	})
}

// helicalinsight's shape: the name a call reads is fetched by key from a
// properties map, and the key is set in a .properties file.
func TestDetectJavaMapKeyToProperties(t *testing.T) {
	_, out := Inventory(repo.Open(realrepo.Checkout(t, realrepo.HelicalInsight)))
	var got []string
	for _, e := range out {
		if e.File == "server/presentation/src/main/resources/project.properties" {
			got = append(got, fmt.Sprintf("%d %s %s", e.Line, e.Attrs[authreport.AttrAlg], e.Attrs["detail"]))
		}
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], "91 HS256 ") || !strings.Contains(got[0], "TokenProvider.java:138") {
		t.Fatalf("%v", got)
	}
}
