package verify

import "testing"

// nginx before 1.27.x names a group without an OpenSSL NID by its
// codepoint: the ingress-nginx v1.15.1 controller (nginx 1.27.1, OpenSSL
// 3.5.5) logs X25519MLKEM768 as "0x11ec" in $ssl_curve.
func TestLoggedGroup(t *testing.T) {
	for _, c := range []struct {
		log, want string
		ok        bool
	}{
		{"TLSv1.3 X25519MLKEM768\n", "X25519MLKEM768", true},
		{"TLSv1.3 0x11ec\n", "X25519MLKEM768", true},
		{"TLSv1.3 0x11EC\n", "X25519MLKEM768", true},
		{"TLSv1.3 0x11eb\n", "X25519MLKEM768", false},
		{"TLSv1.3 0x11eb\n", "SecP256r1MLKEM768", true},
		{"TLSv1.3 prime256v1\n", "P-256", true},
		{"TLSv1.3 x25519\n", "X25519", true},
		{"TLSv1.3 X25519\n", "X25519MLKEM768", false},
		{"", "X25519MLKEM768", false},
		{"TLSv1.3 X25519\n", "", false},
		{"curve=X25519MLKEM768 proto=TLSv1.3", "X25519MLKEM768", true},
		{"[ssl_curve:x25519mlkem768]", "X25519MLKEM768", true},
		{`{"group":"SecP384r1MLKEM1024"}`, "SecP384r1MLKEM1024", true},
	} {
		if got := loggedGroup(c.log, c.want); got != c.ok {
			t.Errorf("loggedGroup(%q, %q) = %v", c.log, c.want, got)
		}
	}
}
