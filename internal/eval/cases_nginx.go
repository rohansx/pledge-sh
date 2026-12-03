package eval

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/realrepo"
)

const nginxSite = `server {
    listen 443 ssl;
    server_name shop.test;
    ssl_certificate /etc/tls/tls.crt;
    ssl_certificate_key /etc/tls/tls.key;
    ssl_ecdh_curve X25519:prime256v1;
    location / { return 200 "ok\n"; }
}
`

func init() {
	h5bp := realrepo.H5BPNginx
	Register(
		Case{ID: "nginx-h5bp-balanced", Stack: "nginx", Pin: &h5bp, File: "h5bp/tls/policy_balanced.conf",
			Want: fix.Fixed, WantDiff: []string{"X25519MLKEM768/secp384r1"},
			Why: "A real policy file that allows TLS 1.2 only and pins classical curves."},
		Case{ID: "nginx-h5bp-strict", Stack: "nginx", Pin: &h5bp, File: "h5bp/tls/policy_strict.conf",
			Want: fix.Fixed, WantDiff: []string{"X25519MLKEM768"},
			Why: "TLS 1.3 only, with the curve list pinned to classical groups."},
		Case{ID: "nginx-h5bp-strict-profile", Stack: "nginx", Pin: &h5bp, File: "h5bp/tls/policy_strict.conf",
			Policy: "version: 1\nkey_exchange:\n  profile: strict\n", Want: fix.Fixed, WantDiff: []string{"ssl_ecdh_curve X25519MLKEM768;"},
			Why: "The strict profile keeps no classical group."},
		Case{ID: "nginx-h5bp-cnsa2", Stack: "nginx", Pin: &h5bp, File: "h5bp/tls/policy_strict.conf",
			Policy: "version: 1\nkey_exchange:\n  profile: cnsa2\n", Want: fix.Fixed, WantDiff: []string{"SecP384r1MLKEM1024"},
			Why: "CNSA 2.0 needs ML-KEM-1024."},
		Case{ID: "nginx-already-ready", Stack: "nginx", File: "tls.conf", Want: fix.Ready, WantCode: finding.Ready,
			Files: map[string]string{"tls.conf": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768/secp384r1;\n"},
			Why:   "Nothing to change: a pull request here would be noise."},
		Case{ID: "nginx-fallback-trap", Stack: "nginx", File: "tls.conf", Want: fix.Fixed, WantCode: finding.FallbackTrap,
			Files:    map[string]string{"tls.conf": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n"},
			WantDiff: []string{"X25519MLKEM768/secp384r1"},
			Why:      "The hybrid is listed, but a client that sends a P-384 share is silently given P-384."},
		Case{ID: "nginx-ubuntu-2404-openssl30", Stack: "nginx", File: "site.conf", Want: fix.Fixed, WantCode: finding.LibTooOld,
			Files: map[string]string{"site.conf": nginxSite,
				"Dockerfile": "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y --no-install-recommends nginx && rm -rf /var/lib/apt/lists/*\nCOPY site.conf /etc/nginx/sites-enabled/default\nCMD [\"nginx\", \"-g\", \"daemon off;\"]\n"},
			WantDiff: []string{"+FROM ubuntu:26.04"},
			Why:      "The group list cannot work until the base image carries OpenSSL 3.5."},
		Case{ID: "nginx-old-image-tag", Stack: "nginx", File: "tls.conf", Want: fix.Fixed, WantCode: finding.LibTooOld,
			Files:    map[string]string{"tls.conf": "ssl_ecdh_curve X25519;\n", "Dockerfile": "FROM nginx:1.27\nCOPY tls.conf /etc/nginx/snippets/tls.conf\n"},
			WantDiff: []string{"+FROM nginx:1.29"},
			Why:      "nginx:1.27 links OpenSSL 3.3."},
		Case{ID: "nginx-no-upgrade-path", Stack: "nginx", File: "tls.conf", Want: fix.Blocked,
			Files: map[string]string{"tls.conf": "ssl_ecdh_curve X25519;\n"}, Attrs: map[string]string{"test_image": "nginx:1.27"},
			Why: "The image is controlled outside the repository: the right answer is a blocker report, not a guess."},
		Case{ID: "nginx-helm-value", Stack: "nginx", File: "chart/templates/nginx-tls.conf", Want: fix.Fixed,
			WantDiff: []string{"chart/values.yaml", `+  curves: "X25519MLKEM768/secp384r1"`},
			Files: map[string]string{
				"chart/Chart.yaml":               "apiVersion: v2\nname: web\nversion: 0.1.0\n",
				"chart/values.yaml":              "tls:\n  curves: \"X25519:prime256v1\"\n",
				"chart/templates/nginx-tls.conf": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve {{ .Values.tls.curves }};\n"},
			Why: "The value is defined in values.yaml; the template must not be edited."},
		Case{ID: "nginx-strict-affects-tls12", Stack: "nginx", File: "tls.conf", Want: fix.Fixed,
			Policy: "version: 1\nkey_exchange:\n  profile: strict\n",
			Files:  map[string]string{"tls.conf": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519:secp384r1;\n"},
			Why:    "Under the strict profile TLS 1.2 clients stop connecting; the proof must expect that, not fail on it."},
	)
}
