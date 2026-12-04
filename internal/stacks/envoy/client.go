package envoy

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/stack"
)

// ClientPort is where a client rig's plain-HTTP listener answers, on the
// container's loopback address only. A request to it is routed through the
// cluster under test, so Envoy dials upstream with that cluster's TLS.
const ClientPort = 15999

const clientListenerName = "pledge_client"

// dstHeader names the upstream host of one request to an original-destination
// cluster with use_http_header set. One Envoy can then reach every test
// server of the client suite, each on its own port, without a restart.
const dstHeader = "x-envoy-original-dst-host"

// clientReady succeeds once the listener accepts connections, which Envoy
// does only after its clusters have initialised.
var clientReady = []string{"bash", "-c", fmt.Sprintf("exec 3<>/dev/tcp/127.0.0.1/%d", ClientPort)}

// clientConnect sends one HTTP/1.1 request through the listener, naming the
// test server (host:port, the first argument) in dstHeader. The test server
// completes the TLS handshake and closes without an HTTP answer, so Envoy
// replies 503; what counts is the ClientHello the test server recorded. The
// script fails only when the listener does not answer.
var clientConnect = []string{"bash", "-c", fmt.Sprintf(`exec 3<>/dev/tcp/127.0.0.1/%d || exit 1
printf 'GET / HTTP/1.1\r\nHost: pledge-client\r\n%s: %%s\r\nConnection: close\r\n\r\n' "$1" >&3
timeout 15 cat <&3
exit 0`, ClientPort, dstHeader), "pledge-connect"}

type m = map[string]any

// Keys of a cluster that choose or reach its upstream hosts. They are
// removed when the cluster becomes an original-destination cluster.
var addressKeys = []string{
	"load_assignment", "hosts", "eds_cluster_config", "cluster_type",
	"dns_lookup_family", "dns_resolvers", "dns_resolution_config", "typed_dns_resolver_config",
	"dns_refresh_rate", "dns_failure_refresh_rate", "respect_dns_ttl", "use_tcp_for_dns_lookups",
	"health_checks", "outlier_detection", "lb_subset_config", "ring_hash_lb_config",
	"maglev_lb_config", "least_request_lb_config", "round_robin_lb_config", "load_balancing_policy",
	"common_lb_config", "preconnect_policy", "upstream_bind_config", "lrs_server",
}

// Keys of a common_tls_context that load the client certificate or decide
// how the server's certificate is validated.
var certKeys = []string{
	"tls_certificates", "tls_certificate_sds_secret_configs", "tls_certificate_provider_instance",
	"tls_certificate_certificate_provider", "tls_certificate_certificate_provider_instance",
	"validation_context", "validation_context_sds_secret_config", "combined_validation_context",
	"validation_context_certificate_provider", "validation_context_certificate_provider_instance",
	"custom_handshaker",
}

// clusterAddress describes where a cluster sends traffic, for the rig note.
func clusterAddress(c m) string {
	var addrs []string
	var visit func(v any)
	visit = func(v any) {
		switch x := v.(type) {
		case m:
			if sa, ok := x["socket_address"].(m); ok {
				addrs = append(addrs, fmt.Sprintf("%v:%v", sa["address"], sa["port_value"]))
			}
			if p, ok := x["pipe"].(m); ok {
				addrs = append(addrs, fmt.Sprintf("pipe %v", p["path"]))
			}
			for _, k := range sortedKeys(x) {
				if k != "socket_address" && k != "pipe" {
					visit(x[k])
				}
			}
		case []any:
			for _, e := range x {
				visit(e)
			}
		}
	}
	visit(c["load_assignment"])
	visit(c["hosts"])
	switch {
	case len(addrs) > 0:
		return strings.Join(addrs, ", ")
	case c["eds_cluster_config"] != nil || c["type"] == "EDS":
		return "endpoints from EDS"
	}
	return "no address written in the file"
}

func sortedKeys(x m) []string {
	keys := make([]string, 0, len(x))
	for k := range x {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// upstreamContexts returns every UpstreamTlsContext below v.
func upstreamContexts(v any) []m {
	var out []m
	switch x := v.(type) {
	case m:
		if t, _ := x["@type"].(string); strings.HasSuffix(t, upstreamType) {
			return []m{x}
		}
		for _, k := range sortedKeys(x) {
			out = append(out, upstreamContexts(x[k])...)
		}
	case []any:
		for _, e := range x {
			out = append(out, upstreamContexts(e)...)
		}
	}
	return out
}

// pointAtTestServers rewrites a decoded cluster, in place, so that it dials
// whichever test server a request names and trusts the test servers'
// throwaway CA. Its TLS parameters, SNI and ALPN stay as written. It returns
// what was replaced, for the rig note.
func pointAtTestServers(c m) (replaced []string, err error) {
	ctxs := upstreamContexts(c)
	if len(ctxs) == 0 {
		return nil, fmt.Errorf("the cluster has no UpstreamTlsContext")
	}
	replaced = append(replaced, "its address ("+clusterAddress(c)+")")
	for _, k := range addressKeys {
		delete(c, k)
	}
	c["type"] = "ORIGINAL_DST"
	c["lb_policy"] = "CLUSTER_PROVIDED"
	c["original_dst_lb_config"] = m{"use_http_header": true}
	c["connect_timeout"] = "5s"
	var certs, validation bool
	for _, ctx := range ctxs {
		common, _ := ctx["common_tls_context"].(m)
		if common == nil {
			common = m{}
			ctx["common_tls_context"] = common
		}
		for _, k := range certKeys {
			if _, ok := common[k]; ok {
				if strings.HasPrefix(k, "tls_certificate") {
					certs = true
				} else {
					validation = true
				}
				delete(common, k)
			}
		}
		common["validation_context"] = m{"trusted_ca": m{"filename": "/pledge/roots.pem"}}
	}
	if certs {
		replaced = append(replaced, "its client certificate (removed: the test servers ask for none)")
	}
	what := "no certificate validation, which now trusts"
	if validation {
		what = "its certificate validation (CA and name matching), replaced by trust in"
	}
	replaced = append(replaced, what+" the test servers' throwaway CA")
	return replaced, nil
}

// clientListener routes every request on ClientPort to the cluster.
func clientListener(cluster string) m {
	const api = "type.googleapis.com/envoy.extensions."
	hcm := m{
		"@type":        api + "filters.network.http_connection_manager.v3.HttpConnectionManager",
		"stat_prefix":  "pledge_client",
		"http_filters": []any{m{"name": "envoy.filters.http.router", "typed_config": m{"@type": api + "filters.http.router.v3.Router"}}},
		"route_config": m{"virtual_hosts": []any{m{"name": "pledge", "domains": []any{"*"},
			"routes": []any{m{"match": m{"prefix": "/"}, "route": m{"cluster": cluster, "timeout": "15s"}}}}}},
	}
	return m{
		"name":    clientListenerName,
		"address": m{"socket_address": m{"address": "127.0.0.1", "port_value": ClientPort}},
		"filter_chains": []any{m{
			"filters": []any{m{"name": "envoy.filters.network.http_connection_manager", "typed_config": hcm}},
		}},
	}
}

// certFiles lists the certificate files the rest of a bootstrap loads, so
// they can be mounted with throwaway certificates.
func certFiles(v any) []stack.FileMount {
	seen := map[string]bool{}
	var mounts []stack.FileMount
	var visit func(v any)
	visit = func(v any) {
		switch x := v.(type) {
		case m:
			for _, key := range []string{"certificate_chain", "private_key", "trusted_ca"} {
				sub, _ := x[key].(m)
				f, _ := sub["filename"].(string)
				if strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "/pledge/") && !seen[f] {
					seen[f] = true
					kind := map[string]string{"certificate_chain": "cert", "private_key": "key", "trusted_ca": "chain"}[key]
					mounts = append(mounts, stack.FileMount{Container: f, Cert: kind})
				}
			}
			for _, k := range sortedKeys(x) {
				visit(x[k])
			}
		case []any:
			for _, e := range x {
				visit(e)
			}
		}
	}
	visit(v)
	return mounts
}

func clientRigOf(img string, boot m, note string, mounts []stack.FileMount) (*stack.Rig, error) {
	out, err := yaml.Marshal(boot)
	if err != nil {
		return nil, err
	}
	out = append([]byte("# Generated by Pledge for testing only. Never written to the repository.\n"), out...)
	const conf = "/pledge/envoy-client.yaml"
	files := append([]stack.FileMount{
		{Container: conf, Content: out},
		{Container: "/pledge/roots.pem", Cert: "roots"},
	}, mounts...)
	return &stack.Rig{
		Image:      img,
		Files:      files,
		Cmd:        []string{"envoy", "-c", conf, "--log-level", "warn"},
		ConfigTest: []string{"envoy", "--mode", "validate", "-c", conf},
		VersionCmd: []string{"envoy", "--version"}, ParseVersion: ParseVersion,
		ServerName: "pledge-throwaway.test",
		Client:     &stack.ClientRig{Ready: clientReady, Connect: clientConnect},
		Notes:      []string{note},
	}, nil
}

// clientRigs builds the rigs for an upstream (client) context:
//
//	full     a copy of the repository's bootstrap, with the cluster under
//	         test pointed at the test servers and a listener added
//	extract  the cluster alone, as written apart from the same replacements,
//	         in a minimal bootstrap with that listener
func (s *site) clientRigs(img string) ([]*stack.Rig, error) {
	if s.cluster == nil || s.ep.Name == "" {
		return nil, &stack.ErrNoRig{Reason: "this upstream (client) TLS context is not inside a named cluster, so there is no cluster to send a request through. No handshake was run."}
	}
	name := s.ep.Name
	const common = " A request to a plain-HTTP listener added on 127.0.0.1:%d was routed through the cluster, so Envoy dialled each of Pledge's test servers, which recorded the ClientHello it sent. Its tls_params, sni and alpn_protocols are as written. No server the application talks to was contacted."
	var rigs []*stack.Rig

	// full: the repository's own bootstrap, when the cluster is one of its
	// static clusters.
	inStatic := false
	if static := mapPath(s.root, "static_resources", "clusters"); static != nil {
		for _, c := range static.Content {
			if deref(c) == s.cluster {
				inStatic = true
			}
		}
	}
	if inStatic {
		var boot m
		if err := s.root.Decode(&boot); err == nil {
			sr, _ := boot["static_resources"].(m)
			clusters, _ := sr["clusters"].([]any)
			var target m
			for _, c := range clusters {
				if cm, ok := c.(m); ok && cm["name"] == name {
					target = cm
				}
			}
			if target != nil {
				replaced, err := pointAtTestServers(target)
				if err != nil {
					return nil, &stack.ErrNoRig{Reason: "cluster " + name + ": " + err.Error() + ". No handshake was run."}
				}
				var dropped []string
				for _, k := range []string{"dynamic_resources", "admin", "hds_config"} {
					if _, ok := boot[k]; ok {
						delete(boot, k)
						dropped = append(dropped, k)
					}
				}
				listeners, _ := sr["listeners"].([]any)
				sr["listeners"] = append(listeners, clientListener(name))
				note := fmt.Sprintf("full: tested the repository's own bootstrap %s on %s, from a copy in which cluster %s was changed: %s.", s.rel, img, name, strings.Join(replaced, "; "))
				if len(dropped) > 0 {
					note += " Removed from the copy: " + strings.Join(dropped, ", ") + " (no control plane or admin endpoint is run)."
				}
				note += " Certificate files the rest of the bootstrap loads were replaced by throwaway ones."
				rig, err := clientRigOf(img, boot, fmt.Sprintf(note+common, ClientPort), certFiles(boot))
				if err != nil {
					return nil, err
				}
				rigs = append(rigs, rig)
			}
		}
	}

	// extract: the cluster alone.
	var cluster m
	if err := s.cluster.Decode(&cluster); err != nil {
		return nil, fmt.Errorf("envoy: %s: cluster %s: %w", s.rel, name, err)
	}
	replaced, err := pointAtTestServers(cluster)
	if err != nil {
		return nil, &stack.ErrNoRig{Reason: "cluster " + name + ": " + err.Error() + ". No handshake was run."}
	}
	boot := m{"static_resources": m{"clusters": []any{cluster}, "listeners": []any{clientListener(name)}}}
	note := fmt.Sprintf("extract: tested cluster %s of %s on its own in a minimal Envoy bootstrap on %s, changed so: %s. The rest of %s was not started.",
		name, s.rel, img, strings.Join(replaced, "; "), path.Base(s.rel))
	rig, err := clientRigOf(img, boot, fmt.Sprintf(note+common, ClientPort), nil)
	if err != nil {
		return nil, err
	}
	return append(rigs, rig), nil
}

// UpstreamClientRig runs an upstream TLS context that is not written as an
// Envoy cluster, such as the backend TLS settings of an Envoy Gateway
// resource, which the gateway turns into a cluster's UpstreamTlsContext.
// common is the context's common_tls_context (tls_params, alpn_protocols)
// as the caller rendered it. The cluster is pointed at the test servers in
// the same way as clusters read from a bootstrap, and a request to the
// plain-HTTP listener on 127.0.0.1:ClientPort is routed through it. note is
// the first rig note; a sentence on how the request is routed is appended.
func UpstreamClientRig(img, cluster string, common map[string]any, note string) (*stack.Rig, error) {
	c := m{
		"name": cluster,
		"transport_socket": m{
			"name": "envoy.transport_sockets.tls",
			"typed_config": m{
				"@type":              "type.googleapis.com/" + upstreamType,
				"common_tls_context": m(common),
			},
		},
	}
	if _, err := pointAtTestServers(c); err != nil {
		return nil, err
	}
	boot := m{"static_resources": m{"clusters": []any{c}, "listeners": []any{clientListener(cluster)}}}
	return clientRigOf(img, boot, note+fmt.Sprintf(" A request to a plain-HTTP listener added on 127.0.0.1:%d was routed through that cluster, so Envoy dialled each of Pledge's test servers, which recorded the ClientHello it sent. No server the application talks to was contacted.", ClientPort), nil)
}

// AffectedServers names the upstreams an edited upstream context stops
// reaching under the profile (see affectedServers). It is exported for
// stacks whose settings become an Envoy upstream context.
func AffectedServers(baseline *harness.Report, kx policy.KX) []string {
	return affectedServers(baseline, kx)
}
