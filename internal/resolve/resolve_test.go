package resolve

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/repo"
)

func tree(t *testing.T, files map[string]string) *repo.Repo {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(content), 0o644)
	}
	return repo.Open(dir)
}

func TestHelmValue(t *testing.T) {
	r := tree(t, map[string]string{
		"chart/Chart.yaml":           "name: x\n",
		"chart/values.yaml":          "replicas: 2\ntls:\n  # curves offered\n  curves: \"X25519:prime256v1\"\n  minVersion: TLSv1.2\n",
		"chart/templates/nginx.conf": "ssl_ecdh_curve {{ .Values.tls.curves }};\n",
		"chart/templates/other.yaml": "x: 1\n",
	})
	res, ok := Deterministic(r, "chart/templates/nginx.conf", "{{ .Values.tls.curves }}")
	if !ok || res.File != "chart/values.yaml" || res.Line != 4 || res.Value != "X25519:prime256v1" {
		t.Fatalf("%+v %v", res, ok)
	}
	if err := Apply(r, res, "X25519MLKEM768/secp384r1"); err != nil {
		t.Fatal(err)
	}
	data, _ := r.Read("chart/values.yaml")
	if !strings.Contains(string(data), "  curves: \"X25519MLKEM768/secp384r1\"\n  minVersion: TLSv1.2\n") {
		t.Fatalf("%s", data)
	}
	cur, _ := Current(r, res, len("X25519MLKEM768/secp384r1"))
	if cur != "X25519MLKEM768/secp384r1" {
		t.Fatal(cur)
	}
	if _, ok := Deterministic(r, "chart/templates/nginx.conf", `{{ .Values.tls.missing | default "x" }}`); ok {
		t.Fatal("missing key resolved")
	}
}

func TestEnvDefinitions(t *testing.T) {
	cases := map[string]string{
		"Dockerfile":         "FROM nginx:1.29\nENV KX_GROUPS=X25519:prime256v1 OTHER=1\n",
		"docker-compose.yml": "services:\n  web:\n    environment:\n      KX_GROUPS: \"X25519:prime256v1\"\n",
		"compose.yaml":       "services:\n  web:\n    environment:\n      - KX_GROUPS=X25519:prime256v1\n",
		"k8s/deploy.yaml":    "env:\n  - name: KX_GROUPS\n    value: \"X25519:prime256v1\"\n",
		"run.sh":             "#!/bin/sh\nexport KX_GROUPS='X25519:prime256v1'\n",
	}
	for file, content := range cases {
		r := tree(t, map[string]string{file: content, "tpl.conf.template": "ssl_ecdh_curve ${KX_GROUPS};\n"})
		res, ok := Deterministic(r, "tpl.conf.template", "${KX_GROUPS}")
		if !ok || res.File != file || !strings.HasPrefix(res.Value, "X25519:prime256v1") {
			t.Errorf("%s: %+v %v", file, res, ok)
			continue
		}
		data, _ := r.Read(file)
		if string(data[res.Start:res.End]) != res.Value {
			t.Errorf("%s: span does not cover the value", file)
		}
	}
	r := tree(t, map[string]string{"t.conf": "ssl_ecdh_curve ${KX:-X25519:prime256v1};\n"})
	res, ok := Deterministic(r, "t.conf", "${KX:-X25519:prime256v1}")
	if !ok || res.File != "t.conf" || res.Value != "X25519:prime256v1" {
		t.Fatalf("inline default: %+v", res)
	}
}

func TestAnsibleDefault(t *testing.T) {
	r := tree(t, map[string]string{
		"roles/nginx/templates/tls.conf.j2": "ssl_ecdh_curve {{ nginx_ssl_curves }};\n",
		"roles/nginx/defaults/main.yml":     "---\nnginx_ssl_curves: X25519:secp384r1\n",
	})
	res, ok := Deterministic(r, "roles/nginx/templates/tls.conf.j2", "{{ nginx_ssl_curves }}")
	if !ok || res.File != "roles/nginx/defaults/main.yml" || res.Value != "X25519:secp384r1" {
		t.Fatalf("%+v", res)
	}
}

func TestValidateModelProposal(t *testing.T) {
	r := tree(t, map[string]string{
		"entry.py":  "import os\nos.environ.setdefault(\"KX_GROUPS\", \"X25519:prime256v1\")\n",
		"README.md": "docs\nKX_GROUPS is the curve list. Example: X25519 and X25519 again\n",
	})
	res, err := Validate(r, "${KX_GROUPS}", "entry.py", "X25519:prime256v1")
	if err != nil || res.Line != 2 {
		t.Fatal(res, err)
	}
	// A value that is not on a line naming the variable is rejected.
	if _, err := Validate(r, "${KX_GROUPS}", "README.md", "docs"); err == nil {
		t.Fatal("accepted a location that does not mention the variable")
	}
	// Ambiguous locations are rejected.
	if _, err := Validate(r, "${KX_GROUPS}", "README.md", "X25519"); err == nil {
		t.Fatal("accepted an ambiguous location")
	}
	if _, err := Validate(r, "${KX_GROUPS}", "../etc/passwd", "root"); err == nil {
		t.Fatal("accepted a path outside the repository")
	}
}
