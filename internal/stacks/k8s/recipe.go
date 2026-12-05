package k8s

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/envoy"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "k8s-ingress-kx@1.1.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// RenderGroups implements stack.GroupSyntax: ingress-nginx passes
// ssl-ecdh-curve to nginx unchanged, so the notation is OpenSSL's.
func (Stack) RenderGroups(kx policy.KX) string { return stack.OpenSSLGroups(kx) }

// ParseGroups implements stack.GroupSyntax.
func (Stack) ParseGroups(raw string) ([]string, [][]string) { return stack.ParseOpenSSLGroups(raw) }

// edit applies one structured change: re-read, re-parse, change, re-parse
// the result, write. It reports whether anything changed.
func edit(r *repo.Repo, id string, fn func(s *site) ([]byte, error)) (bool, error) {
	s, err := findSite(r, id)
	if err != nil {
		return false, err
	}
	out, err := fn(s)
	if err != nil {
		return false, fmt.Errorf("k8s-ingress: %s: %w", s.rel, err)
	}
	if out == nil || string(out) == string(s.doc.data) {
		return false, nil
	}
	if _, err := parseYAML(out); err != nil {
		return false, fmt.Errorf("k8s-ingress: edit to %s produced invalid YAML: %w", s.rel, err)
	}
	return true, r.Write(s.rel, out)
}

// setKey sets a scalar in the settings mapping, adding the key when absent.
func setKey(s *site, node *yaml.Node, key, value string) ([]byte, error) {
	if node != nil {
		if node.Value == value {
			return nil, nil
		}
		return s.doc.setScalar(node, value)
	}
	return s.doc.addKey(s.cfg, key, yq(value, '"'))
}

// Fix implements stack.Fixer.
//
// ingress-nginx backend TLS: see fixNginxBackend in backend.go.
//
// ingress-nginx. Precondition: the controller's OpenSSL has ML-KEM; a
// release known to ship an older one is a blocker, because the project is
// retired; the blocker names the releases built with OpenSSL 3.5. The edit: ssl-ecdh-curve
// becomes the profile's groups with one tier per hybrid, and ssl-protocols
// gains TLSv1.3.
//
// Envoy Gateway. The edit: ecdhCurves becomes the profile's groups in
// preference order and maxVersion is raised to 1.3.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if s.kind == KindNginxBackend {
		return fixNginxBackend(r, s, ep, kx, fc)
	}
	if s.kind == KindPolicyBackend && s.policyState != policySet {
		want := envoy.Curves(kx)
		if s.policyState != policyAdd {
			return nil, policyBlocked(s, want)
		}
		ch, err := fixPolicyAdd(s, ep, want, kx.TLS12 == "disable", func(fn func(s *site) ([]byte, error)) (bool, error) { return edit(r, ep.ID, fn) })
		if err != nil {
			return nil, err
		}
		ch.Summary = fmt.Sprintf("Sets the key exchange of Envoy Gateway's connections to its backends to %s under the %s profile.", strings.Join(want, ", "), kx.Profile)
		ch.Notes = policyNotes(s)
		ch.Affected = envoy.AffectedServers(fc.Baseline, kx)
		return ch, nil
	}
	ch := &stack.Change{}
	where := "`" + s.rel + "`"

	if s.kind == KindClientTLS || s.kind == KindBackendTLS || s.kind == KindPolicyBackend {
		if bl := s.gatewayBlocked(); bl != nil {
			return nil, bl
		}
		want := envoy.Curves(kx)
		if strings.Contains(fc.LastLog, "Failed to initialize ECDH curves") {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("Envoy refuses to start with ecdh_curves %s: it does not recognise every group the %s profile requires.", strings.Join(want, ", "), kx.Profile)}
		}
		old := s.ep.GroupsRaw
		did, err := edit(r, ep.ID, func(s *site) ([]byte, error) {
			if s.curves == nil {
				return s.doc.addKey(s.cfg, "ecdhCurves", yl(want...))
			}
			var cur []string
			for _, c := range s.curves.Content {
				cur = append(cur, scalarText(c))
			}
			if strings.Join(cur, ",") == strings.Join(want, ",") {
				return nil, nil
			}
			return s.doc.setList(s.curves, want)
		})
		if err != nil {
			return nil, err
		}
		if did {
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `ecdhCurves` of %s to `%s` in %s (was %s).", s.ep.Name, strings.Join(want, ", "), where, old))
		}
		did, err = edit(r, ep.ID, func(s *site) ([]byte, error) {
			if s.maxV == nil || s.ep.TLS13 {
				return nil, nil
			}
			return s.doc.setScalar(s.maxV, "1.3")
		})
		if err != nil {
			return nil, err
		}
		if did {
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `maxVersion: \"1.3\"` in %s (was %s).", where, scalarText(s.maxV)))
		}
		if kx.TLS12 == "disable" {
			did, err = edit(r, ep.ID, func(s *site) ([]byte, error) { return setKey(s, s.minV, "minVersion", "1.3") })
			if err != nil {
				return nil, err
			}
			if did {
				ch.Steps = append(ch.Steps, fmt.Sprintf("Set `minVersion: \"1.3\"` in %s, because the policy disables TLS 1.2.", where))
			}
		}
		if len(ch.Steps) == 0 {
			return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
		}
		ch.Files = []string{s.rel}
		ch.Summary = fmt.Sprintf("Sets Envoy Gateway key exchange to %s under the %s profile.", strings.Join(want, ", "), kx.Profile)
		ch.Notes = append(ch.Notes, "Envoy Gateway was not started. The change relies on Envoy Gateway copying ecdhCurves into Envoy's tls_params unchanged and on the Envoy build it deploys recognising these group names.")
		ch.Affected = stack.AffectedClients(fc.Baseline, kx)
		if s.kind == KindPolicyBackend {
			ch.Notes = policyNotes(s)
			ch.Affected = envoy.AffectedServers(fc.Baseline, kx)
		}
		if s.kind == KindBackendTLS {
			ch.Notes = append(ch.Notes, "This is the gateway's connection to its backends. The settings were tested as the upstream TLS context of a cluster in stock Envoy, with Envoy Gateway's defaults (TLS 1.2 to 1.3) where a version is not written.", stack.OutboundNote)
			ch.Affected = envoy.AffectedServers(fc.Baseline, kx)
		}
		return ch, nil
	}

	// ingress-nginx.
	if lib := s.ep.LibraryVersion; lib != "" {
		if ok, known := finding.LibrarySupportsHybrid("OpenSSL", lib); known && !ok {
			return nil, &stack.Blocked{
				Reason: fmt.Sprintf("The ingress-nginx controller %s (%s) is built with OpenSSL %s, which has no ML-KEM, so no ConfigMap value can enable the hybrid. %s Moving the controller is a cluster change Pledge does not make. %s",
					s.ep.StackVersion, s.ep.Attrs["controller_image"], lib, firstHybridReleases, Retired),
				Tried: []string{"looked up the controller release's OpenSSL in the table measured from the released images"},
			}
		}
	}
	if s.kind == KindImage {
		return nil, &stack.Blocked{Reason: "Only the controller image was found, with no ConfigMap or Helm values in this repository to set ssl-ecdh-curve in. " + Retired}
	}
	if s.ep.Templated {
		return nil, &stack.Unresolved{File: s.rel, Line: s.ep.Line, Expr: s.ep.GroupsRaw, Reason: "ssl-ecdh-curve comes from a template expression"}
	}
	groups := stack.OpenSSLGroups(kx)
	old := s.ep.GroupsRaw
	did, err := edit(r, ep.ID, func(s *site) ([]byte, error) { return setKey(s, s.curve, "ssl-ecdh-curve", groups) })
	if err != nil {
		return nil, err
	}
	if did {
		ch.Steps = append(ch.Steps, fmt.Sprintf("Set `ssl-ecdh-curve` to `%s` in %s (was %s).", groups, where, old))
	}
	did, err = edit(r, ep.ID, func(s *site) ([]byte, error) {
		switch {
		case kx.TLS12 == "disable":
			return setKey(s, s.proto, "ssl-protocols", "TLSv1.3")
		case s.proto != nil && !s.ep.TLS13:
			return s.doc.setScalar(s.proto, strings.TrimSpace(s.proto.Value+" TLSv1.3"))
		}
		return nil, nil
	})
	if err != nil {
		return nil, err
	}
	if did {
		ch.Steps = append(ch.Steps, fmt.Sprintf("Enabled TLS 1.3 in `ssl-protocols` in %s.", where))
	}
	if len(ch.Steps) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	ch.Files = []string{s.rel}
	ch.Summary = fmt.Sprintf("Sets ingress-nginx key exchange to %s under the %s profile.", groups, kx.Profile)
	ch.Notes = append(ch.Notes,
		"The ingress-nginx controller's Go process was not started. The values were tested as nginx directives on the controller's own image when the repository names a published release and the image could be pulled, otherwise on a stock nginx built with OpenSSL 3.5; the rig note says which. The controller accepts this group list only if its own nginx is built with OpenSSL 3.5 or newer; an older build rejects the configuration and keeps serving the previous one. Check `nginx -V` in the controller pod before merging.",
		Retired)
	if kx.LogGroup {
		ch.Notes = append(ch.Notes, "No logging was added. To measure which clients still connect classically, add `$ssl_curve` to `log-format-upstream`. The controller's nginx (1.27.1 in v1.13.0 to v1.15.1, measured) writes a group OpenSSL has no short name for by its codepoint, so X25519MLKEM768 appears as `0x11ec`, SecP256r1MLKEM768 as `0x11eb` and SecP384r1MLKEM1024 as `0x11ed`.")
	}
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	return ch, nil
}
