// Package deploytest renders the Helm chart and parses the compose file. No
// helm binary is used: the chart keeps to a few template functions, which are
// reimplemented here, so this checks structure but is not a substitute for
// "helm lint" and an install on a real cluster.
package deploytest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/template"

	"gopkg.in/yaml.v3"
)

func render(t *testing.T, override func(v map[string]any)) map[string][]map[string]any {
	t.Helper()
	chart := "../helm/pledge"
	raw, err := os.ReadFile(filepath.Join(chart, "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(raw, &values); err != nil {
		t.Fatalf("values.yaml: %v", err)
	}
	if override != nil {
		override(values)
	}
	funcs := template.FuncMap{
		"quote":  func(v any) string { return fmt.Sprintf("%q", fmt.Sprint(v)) },
		"toJson": func(v any) (string, error) { b, err := json.Marshal(v); return string(b), err },
	}
	out := map[string][]map[string]any{}
	files, _ := filepath.Glob(filepath.Join(chart, "templates", "*.yaml"))
	if len(files) == 0 {
		t.Fatal("no templates")
	}
	for _, f := range files {
		tpl, err := template.New(filepath.Base(f)).Funcs(funcs).Option("missingkey=error").ParseFiles(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		var b bytes.Buffer
		if err := tpl.Execute(&b, map[string]any{"Values": values, "Release": map[string]any{"Name": "pl"}}); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		dec := yaml.NewDecoder(&b)
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); err != nil {
				if err.Error() == "EOF" {
					break
				}
				t.Fatalf("%s renders invalid YAML: %v", f, err)
			}
			if doc != nil {
				out[fmt.Sprint(doc["kind"])] = append(out[fmt.Sprint(doc["kind"])], doc)
			}
		}
	}
	return out
}

func dig(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			l, _ := v.([]any)
			if k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

func TestChartDefaults(t *testing.T) {
	docs := render(t, nil)
	if len(docs["StatefulSet"]) != 1 || len(docs["Service"]) != 1 || len(docs["Ingress"]) != 0 {
		t.Fatalf("kinds: %v", docs)
	}
	ss := docs["StatefulSet"][0]
	cs, _ := dig(ss, "spec", "template", "spec", "containers").([]any)
	if len(cs) != 2 {
		t.Fatalf("want the service and its sandbox, got %d containers", len(cs))
	}
	// Only the sandbox is privileged; the service runs as a normal user.
	if dig(cs[0], "securityContext", "runAsNonRoot") != true || dig(cs[0], "securityContext", "privileged") != nil {
		t.Fatalf("service security context: %v", dig(cs[0], "securityContext"))
	}
	if dig(cs[1], "securityContext", "privileged") != true {
		t.Fatal("sandbox must be privileged to run a container daemon")
	}
	env := map[string]any{}
	for _, e := range dig(cs[0], "env").([]any) {
		env[fmt.Sprint(dig(e, "name"))] = e
	}
	for _, secret := range []string{"PLEDGE_GITHUB_WEBHOOK_SECRET", "PLEDGE_ADMIN_TOKEN", "PLEDGE_DATABASE_URL"} {
		if dig(env[secret], "valueFrom", "secretKeyRef", "name") != "pledge" || dig(env[secret], "value") != nil {
			t.Errorf("%s must come from the Secret, never from values", secret)
		}
	}
	if dig(env["PLEDGE_WORKERS"], "value") != "2" || dig(env["DOCKER_HOST"], "value") != "tcp://127.0.0.1:2375" {
		t.Fatalf("env: %v", env["PLEDGE_WORKERS"])
	}
}

func TestChartWithInferenceAndIngress(t *testing.T) {
	docs := render(t, func(v map[string]any) {
		v["vllm"].(map[string]any)["enabled"] = true
		v["ingress"].(map[string]any)["enabled"] = true
		v["ingress"].(map[string]any)["tlsSecretName"] = "pledge-tls"
		v["model"].(map[string]any)["backend"] = "vllm"
	})
	if len(docs["StatefulSet"]) != 2 || len(docs["Service"]) != 2 || len(docs["Ingress"]) != 1 {
		t.Fatalf("kinds: %d %d %d", len(docs["StatefulSet"]), len(docs["Service"]), len(docs["Ingress"]))
	}
	found := false
	for _, ss := range docs["StatefulSet"] {
		for _, c := range dig(ss, "spec", "template", "spec", "containers").([]any) {
			envs, _ := dig(c, "env").([]any)
			for _, e := range envs {
				if dig(e, "name") == "PLEDGE_VLLM_URL" && dig(e, "value") == "http://pl-vllm:8000/v1" {
					found = true
				}
			}
			if dig(c, "name") == "vllm" && dig(c, "resources", "limits", "nvidia.com/gpu") != 1 {
				t.Fatal("inference server must request a GPU")
			}
		}
	}
	if !found {
		t.Fatal("the service is not pointed at the in-cluster inference server")
	}
}

func TestComposeFile(t *testing.T) {
	raw, err := os.ReadFile("../compose/docker-compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, svc := range []string{"pledge", "sandbox", "db", "vllm"} {
		if dig(doc, "services", svc) == nil {
			t.Errorf("no %s service", svc)
		}
	}
	if dig(doc, "services", "pledge", "privileged") != nil || dig(doc, "services", "sandbox", "privileged") != true {
		t.Fatal("only the sandbox may be privileged")
	}
	// No secret has a default value in the file.
	for _, line := range strings.Split(string(raw), "\n") {
		for _, k := range []string{"ADMIN_TOKEN", "WEBHOOK_SECRET", "POSTGRES_PASSWORD:"} {
			// An empty default (":-}") only makes the setting optional.
			if strings.Contains(line, k) && strings.Contains(line, ":-") && !strings.Contains(line, ":-}") {
				t.Errorf("secret with a default: %s", line)
			}
		}
	}
}
