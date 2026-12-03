package authreport

import "strings"

// Support is whether a library can sign and verify ML-DSA tokens today.
type Support string

const (
	Yes     Support = "yes"
	No      Support = "no"
	Unknown Support = "unknown"
)

// LibrarySupport is one row of the token library matrix. It is data: when a
// library ships ML-DSA, its row changes and nothing else does.
type LibrarySupport struct {
	Library  string  `json:"library"`
	Language string  `json:"language"`
	MLDSA    Support `json:"ml_dsa"`
	Note     string  `json:"note"`
	Source   string  `json:"source"`
	Checked  string  `json:"checked"` // date the source was read
}

// MatrixChecked is the day every row below was read from its source. A row
// says "no" only where the library's own algorithm list was read and has no
// ML-DSA entry; anything not read is "unknown".
const MatrixChecked = "2026-12-03"

// Matrix lists the token libraries the detectors recognise. JOSE algorithm
// names for ML-DSA ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87") are defined by
// RFC 9964.
var Matrix = []LibrarySupport{
	{"jsonwebtoken", "node", No, "The supported algorithm list ends at HS/RS/PS/ES; there is no ML-DSA entry.",
		"https://github.com/auth0/node-jsonwebtoken/blob/master/README.md", MatrixChecked},
	{"jose", "node", Yes, "Version 6.2.19 lists ML-DSA for JOSE (RFC 9964). It relies on the runtime's Web Cryptography ML-DSA support, so the Node.js version decides.",
		"https://github.com/panva/jose/blob/main/README.md", MatrixChecked},
	{"PyJWT", "python", No, "Version 2.15.1 registers HS, RS, PS, ES, ES256K and EdDSA; there is no ML-DSA algorithm.",
		"https://github.com/jpadilla/pyjwt/blob/master/jwt/algorithms.py", MatrixChecked},
	{"python-jose", "python", No, "The algorithm constants end at ES512; there is no ML-DSA algorithm.",
		"https://github.com/mpdavis/python-jose/blob/master/jose/constants.py", MatrixChecked},
	{"joserfc", "python", No, "No ML-DSA algorithm in the repository at commit e65b379.",
		"https://github.com/authlib/joserfc", MatrixChecked},
	{"Authlib", "python", Unknown, "Not checked.", "https://github.com/authlib/authlib", MatrixChecked},
	{"golang-jwt", "go", No, "No ML-DSA signing method in the repository at commit 3623013. A custom jwt.SigningMethod can be registered, which is a code change, not a setting.",
		"https://github.com/golang-jwt/jwt", MatrixChecked},
	{"dgrijalva/jwt-go", "go", No, "Archived; superseded by golang-jwt. No ML-DSA.", "https://github.com/dgrijalva/jwt-go", MatrixChecked},
	{"go-jose", "go", Yes, "The README lists ML-DSA-44, ML-DSA-65 and ML-DSA-87 with crypto/mldsa keys on the main branch; check the release you build against.",
		"https://github.com/go-jose/go-jose/blob/main/README.md", MatrixChecked},
	{"lestrrat-go/jwx", "go", Unknown, "ML-DSA is mentioned in the project's documentation as a companion module; whether the released core signs it was not confirmed.",
		"https://github.com/lestrrat-go/jwx", MatrixChecked},
	{"jjwt", "java", No, "No ML-DSA algorithm in the repository at commit fb71496.", "https://github.com/jwtk/jjwt", MatrixChecked},
	{"nimbus-jose-jwt", "java", Unknown, "Not checked.", "https://connect2id.com/products/nimbus-jose-jwt", MatrixChecked},
	{"spring-security", "java", Unknown, "Follows nimbus-jose-jwt; not checked.", "https://github.com/spring-projects/spring-security", MatrixChecked},
	{"keycloak", "idp", Yes, "The main branch defines ML-DSA-44, ML-DSA-65 and ML-DSA-87 as signature algorithms; which release ships them was not confirmed.",
		"https://github.com/keycloak/keycloak/blob/main/core/src/main/java/org/keycloak/crypto/Algorithm.java", MatrixChecked},
	{"oidc-config", "idp", Unknown, "An OpenID Connect setting; support depends on the identity provider that reads it.", "", MatrixChecked},
	{"jwks", "idp", Unknown, "A published key set; support depends on what signs with it and on every relying party that reads it.", "", MatrixChecked},
}

// Lookup returns the matrix row for a library. A library that has no row is
// unknown, never assumed either way.
func Lookup(library string) LibrarySupport {
	for _, l := range Matrix {
		if strings.EqualFold(l.Library, library) {
			return l
		}
	}
	return LibrarySupport{Library: library, MLDSA: Unknown, Note: "Not in the support matrix.", Checked: MatrixChecked}
}
