package k8s

// Backend (upstream) TLS of the ingress-nginx controller: the connection
// the controller's nginx opens to a Service when an Ingress carries
// nginx.ingress.kubernetes.io/backend-protocol: HTTPS.
//
// What ingress-nginx exposes was read in kubernetes/ingress-nginx at tag
// controller-v1.15.1 (commit 0a5901f3c64f11e92e487799b8da3f00cca37515):
//
//   - internal/ingress/annotations/proxyssl/main.go: the proxy-ssl-*
//     annotations are secret, ciphers, protocols, name, verify,
//     verify-depth and server-name. They are parsed only when
//     proxy-ssl-secret is set (Parse returns early otherwise). Protocols
//     default to "TLSv1.2" and must match ^(TLSv1\.2|TLSv1\.3| )*$; an
//     invalid value also falls back to "TLSv1.2". Ciphers default to
//     "DEFAULT".
//   - rootfs/etc/nginx/template/nginx.tmpl: proxy_ssl_ciphers,
//     proxy_ssl_protocols, proxy_ssl_verify and proxy_ssl_verify_depth are
//     rendered only when the Secret yields a CA file; proxy_ssl_name and
//     proxy_ssl_server_name when set. No proxy_ssl_conf_command is rendered,
//     and no ConfigMap key sets upstream groups: ssl-ecdh-curve is the
//     server side only (http-level ssl_ecdh_curve).
//   - internal/ingress/controller/config/config.go: snippets are the only
//     route to proxy_ssl_conf_command. Annotation snippets
//     (configuration-snippet, server-snippet) are rated Critical and are
//     dropped unless allow-snippet-annotations is "true" (default false)
//     and annotations-risk-level is "Critical" (default "High"). The
//     ConfigMap keys http-snippet, server-snippet and location-snippet are
//     not gated.
//   - internal/ingress/controller/template/template.go (buildProxyPass): a
//     GRPCS backend is dialled with grpc_pass grpcs://, which the proxy_ssl_*
//     directives do not configure; nginx.tmpl renders no grpc_ssl_*
//     directive, so nginx's grpc_ssl_* defaults apply and a snippet's
//     grpc_ssl_conf_command is the only route to the groups.
//
// nginx's own default for proxy_ssl_protocols (src/http/modules/
// ngx_http_proxy_module.c): "TLSv1 TLSv1.1 TLSv1.2" in 1.21.6, "TLSv1
// TLSv1.1 TLSv1.2 TLSv1.3" in 1.25.5 and 1.27.1.

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/nginx"
)

// KindNginxBackend is an Ingress whose backend ingress-nginx dials over TLS.
const KindNginxBackend = "ingress-nginx-backend-tls"

const annPrefix = "nginx.ingress.kubernetes.io/"

// ingressNginxSource names what the facts in this file were read from.
const ingressNginxSource = "kubernetes/ingress-nginx at controller-v1.15.1 (commit 0a5901f3c64f11e92e487799b8da3f00cca37515), internal/ingress/annotations/proxyssl/main.go and rootfs/etc/nginx/template/nginx.tmpl"

// controllerBuild is how one ingress-nginx controller release was built.
type controllerBuild struct {
	alpine, nginx, openssl string
}

// controllerBuilds maps a controller release to its image's Alpine release,
// nginx version and OpenSSL (minor version; the exact build in the comment).
//
// Measured on 5 December 2026 by pulling registry.k8s.io/ingress-nginx/
// controller:vX.Y.Z for every release listed and running, in the image,
// cat /etc/alpine-release and nginx -V ("built with OpenSSL"). The table
// was first read from the source tree at each tag (images/nginx/rootfs/
// Dockerfile, build.sh) and Alpine's openssl APKBUILD; the measurement
// agreed on every OpenSSL minor version, corrected v1.10.0's nginx (1.25.3,
// not 1.21.6) and several Alpine patch releases, and added v1.10.1 to
// v1.10.4 and v1.11.0 to v1.11.2, which the source reading had left out.
// The minor version is what matters here: ML-KEM needs OpenSSL 3.5.
var controllerBuilds = map[string]controllerBuild{
	"1.3.0":  {alpine: "3.16.0", nginx: "1.19.10", openssl: "1.1.1"}, // OpenSSL 1.1.1q
	"1.0.0":  {alpine: "3.13.5", nginx: "1.20.1", openssl: "1.1.1"},  // OpenSSL 1.1.1k, measured 5 December 2026
	"1.0.1":  {alpine: "3.14.2", nginx: "1.19.9", openssl: "1.1.1"},  // OpenSSL 1.1.1l, measured 5 December 2026
	"1.0.2":  {alpine: "3.14.2", nginx: "1.19.9", openssl: "1.1.1"},  // OpenSSL 1.1.1l, measured 5 December 2026
	"1.0.3":  {alpine: "3.14.2", nginx: "1.19.9", openssl: "1.1.1"},  // OpenSSL 1.1.1l, measured 5 December 2026
	"1.0.4":  {alpine: "3.14.2", nginx: "1.19.9", openssl: "1.1.1"},  // OpenSSL 1.1.1l, measured 5 December 2026
	"1.0.5":  {alpine: "3.14.2", nginx: "1.19.9", openssl: "1.1.1"},  // OpenSSL 1.1.1l, measured 5 December 2026
	"1.1.0":  {alpine: "3.14.2", nginx: "1.19.9", openssl: "1.1.1"},  // OpenSSL 1.1.1l, measured 5 December 2026
	"1.1.1":  {alpine: "3.14.2", nginx: "1.19.9", openssl: "1.1.1"},  // OpenSSL 1.1.1l, measured 5 December 2026
	"1.1.2":  {alpine: "3.14.2", nginx: "1.19.9", openssl: "1.1.1"},  // OpenSSL 1.1.1l, measured 5 December 2026
	"1.1.3":  {alpine: "3.14.4", nginx: "1.19.10", openssl: "1.1.1"}, // OpenSSL 1.1.1n, measured 5 December 2026
	"1.2.0":  {alpine: "3.14.6", nginx: "1.19.10", openssl: "1.1.1"}, // OpenSSL 1.1.1n, measured 5 December 2026
	"1.2.1":  {alpine: "3.14.6", nginx: "1.19.10", openssl: "1.1.1"}, // OpenSSL 1.1.1o, measured 5 December 2026
	"1.3.1":  {alpine: "3.16.2", nginx: "1.19.10", openssl: "1.1.1"}, // OpenSSL 1.1.1q, measured 5 December 2026
	"1.4.0":  {alpine: "3.16.2", nginx: "1.19.10", openssl: "1.1.1"}, // OpenSSL 1.1.1q, measured 5 December 2026
	"1.5.1":  {alpine: "3.16.2", nginx: "1.21.6", openssl: "1.1.1"},  // OpenSSL 1.1.1s (nginx built with 1.1.1q), measured 5 December 2026
	"1.6.3":  {alpine: "3.17.0", nginx: "1.21.6", openssl: "3.0"},    // OpenSSL 3.0.8 (nginx built with 3.0.7), measured 5 December 2026
	"1.6.4":  {alpine: "3.17.0", nginx: "1.21.6", openssl: "3.0"},    // OpenSSL 3.0.8 (nginx built with 3.0.7), measured 5 December 2026
	"1.7.0":  {alpine: "3.17.2", nginx: "1.21.6", openssl: "3.0"},    // OpenSSL 3.0.8, measured 5 December 2026
	"1.7.1":  {alpine: "3.17.2", nginx: "1.21.6", openssl: "3.0"},    // OpenSSL 3.0.8, measured 5 December 2026
	"1.8.1":  {alpine: "3.18.0", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.1, measured 5 December 2026
	"1.8.2":  {alpine: "3.18.0", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.2 (nginx built with 3.1.1), measured 5 December 2026
	"1.8.5":  {alpine: "3.18.4", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.4 (nginx built with 3.1.3), measured 5 December 2026
	"1.9.0":  {alpine: "3.18.0", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.2 (nginx built with 3.1.1), measured 5 December 2026
	"1.9.3":  {alpine: "3.18.4", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.3, measured 5 December 2026
	"1.8.0":  {alpine: "3.18.0", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.0
	"1.8.4":  {alpine: "3.18.4", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.3
	"1.9.1":  {alpine: "3.18.0", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.1
	"1.9.4":  {alpine: "3.18.4", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.3
	"1.9.5":  {alpine: "3.19.0", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.4
	"1.9.6":  {alpine: "3.19.0", nginx: "1.21.6", openssl: "3.1"},    // OpenSSL 3.1.4
	"1.10.0": {alpine: "3.19.1", nginx: "1.25.3", openssl: "3.1"},    // OpenSSL 3.1.4
	"1.10.1": {alpine: "3.19.1", nginx: "1.25.3", openssl: "3.1"},    // OpenSSL 3.1.4
	"1.10.2": {alpine: "3.20.0", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.1
	"1.10.3": {alpine: "3.20.0", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.1
	"1.10.4": {alpine: "3.20.0", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.1
	"1.10.5": {alpine: "3.20.3", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.2
	"1.10.6": {alpine: "3.21.0", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.2
	"1.11.0": {alpine: "3.20.0", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.1
	"1.11.1": {alpine: "3.20.0", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.1
	"1.11.2": {alpine: "3.20.0", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.1
	"1.11.3": {alpine: "3.20.3", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.2
	"1.11.4": {alpine: "3.21.0", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.2
	"1.11.5": {alpine: "3.21.3", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.3
	"1.11.6": {alpine: "3.21.3", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.3
	"1.11.7": {alpine: "3.21.3", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.3
	"1.11.8": {alpine: "3.22.0", nginx: "1.25.5", openssl: "3.5"},    // OpenSSL 3.5.0
	"1.12.0": {alpine: "3.21.0", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.2
	"1.12.1": {alpine: "3.21.3", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.3
	"1.12.2": {alpine: "3.21.3", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.3
	"1.12.3": {alpine: "3.21.3", nginx: "1.25.5", openssl: "3.3"},    // OpenSSL 3.3.3
	"1.12.4": {alpine: "3.22.0", nginx: "1.25.5", openssl: "3.5"},    // OpenSSL 3.5.0
	"1.12.5": {alpine: "3.22.1", nginx: "1.25.5", openssl: "3.5"},    // OpenSSL 3.5.1
	"1.12.6": {alpine: "3.22.1", nginx: "1.25.5", openssl: "3.5"},    // OpenSSL 3.5.2
	"1.12.7": {alpine: "3.22.1", nginx: "1.25.5", openssl: "3.5"},    // OpenSSL 3.5.3
	"1.12.8": {alpine: "3.22.2", nginx: "1.25.5", openssl: "3.5"},    // OpenSSL 3.5.4
	"1.13.0": {alpine: "3.22.0", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.0
	"1.13.1": {alpine: "3.22.1", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.1
	"1.13.2": {alpine: "3.22.1", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.2
	"1.13.3": {alpine: "3.22.1", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.3
	"1.13.4": {alpine: "3.22.2", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.4
	"1.13.5": {alpine: "3.22.2", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.4
	"1.13.6": {alpine: "3.23.2", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.4
	"1.13.7": {alpine: "3.23.3", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.4
	"1.13.8": {alpine: "3.23.3", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.5
	"1.13.9": {alpine: "3.23.3", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.5
	"1.14.0": {alpine: "3.22.2", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.4
	"1.14.1": {alpine: "3.22.2", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.4
	"1.14.2": {alpine: "3.23.2", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.4
	"1.14.3": {alpine: "3.23.3", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.4
	"1.14.4": {alpine: "3.23.3", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.5
	"1.14.5": {alpine: "3.23.3", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.5
	"1.15.0": {alpine: "3.23.3", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.5
	"1.15.1": {alpine: "3.23.3", nginx: "1.27.1", openssl: "3.5"},    // OpenSSL 3.5.5
}

// firstHybridReleases is said wherever the controller release matters.
const firstHybridReleases = "Controller releases v1.11.8, v1.12.4 to v1.12.8 and v1.13.0 onwards (chart 4.11.8, 4.12.4 and 4.13.0 onwards) are built on Alpine 3.22 or 3.23 with OpenSSL 3.5; earlier 1.x releases use OpenSSL 3.3 or older, which has no ML-KEM."

// nginxDefaultProtocols is nginx's default proxy_ssl_protocols.
// nginx added TLSv1.3 to the default only after 1.21.6 (read in
// ngx_http_proxy_module.c); the older releases the controller shipped share
// the 1.21.6 default.
func nginxDefaultProtocols(nginxVersion string) string {
	switch nginxVersion {
	case "1.19.9", "1.19.10", "1.20.1", "1.21.6":
		return "TLSv1 TLSv1.1 TLSv1.2"
	}
	return "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3"
}

// oldCharts are chart releases before 4.10.0, whose versions do not follow
// the controller's; each was read from appVersion in
// charts/ingress-nginx/Chart.yaml at its helm-chart-<version> tag.
var oldCharts = map[string]string{ // read 5 December 2026, every helm-chart-4.0.1 to 4.9.1 tag
	"4.0.1":  "1.0.0",
	"4.0.2":  "1.0.1",
	"4.0.3":  "1.0.2",
	"4.0.4":  "1.0.3",
	"4.0.5":  "1.0.3",
	"4.0.6":  "1.0.4",
	"4.0.7":  "1.0.5",
	"4.0.8":  "1.0.5",
	"4.0.9":  "1.0.5",
	"4.0.10": "1.1.0",
	"4.0.11": "1.1.0",
	"4.0.12": "1.1.0",
	"4.0.13": "1.1.0",
	"4.0.15": "1.1.1",
	"4.0.16": "1.1.1",
	"4.0.17": "1.1.1",
	"4.0.18": "1.1.2",
	"4.0.19": "1.1.3",
	"4.1.0":  "1.2.0",
	"4.1.1":  "1.2.0",
	"4.1.2":  "1.2.0",
	"4.1.3":  "1.2.1",
	"4.1.4":  "1.2.1",
	"4.2.0":  "1.3.0",
	"4.2.1":  "1.3.0",
	"4.2.2":  "1.3.0",
	"4.2.3":  "1.3.0",
	"4.2.4":  "1.3.1",
	"4.2.5":  "1.3.1",
	"4.3.0":  "1.4.0",
	"4.4.0":  "1.5.1",
	"4.4.2":  "1.5.1",
	"4.5.0":  "1.6.3",
	"4.5.2":  "1.6.4",
	"4.6.0":  "1.7.0",
	"4.6.1":  "1.7.1",
	"4.7.0":  "1.8.0",
	"4.7.1":  "1.8.1",
	"4.7.2":  "1.8.2",
	"4.7.3":  "1.8.4",
	"4.7.5":  "1.8.5",
	"4.8.0":  "1.9.0",
	"4.8.1":  "1.9.1",
	"4.8.2":  "1.9.3",
	"4.8.3":  "1.9.4",
	"4.9.0":  "1.9.5",
	"4.9.1":  "1.9.6",
}

var chartVersionRE = regexp.MustCompile(`^v?4\.(\d+)\.(\d+)$`)

// chartController maps an ingress-nginx chart version to its controller
// release. From chart 4.10.0 on the chart's minor and patch are the
// controller's (appVersion in charts/ingress-nginx/Chart.yaml at the
// helm-chart-4.10.0 to 4.15.1 tags, sampled).
func chartController(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if c, ok := oldCharts[v]; ok {
		return c
	}
	m := chartVersionRE.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	if minor, _ := strconv.Atoi(m[1]); minor < 10 {
		return ""
	}
	return "1." + m[1] + "." + m[2]
}

// confCmdRE finds the directive that sets an upstream group list: the
// proxy module's for proxy_pass, the grpc module's for grpc_pass.
var confCmdRE = regexp.MustCompile(`(proxy|grpc)_ssl_conf_command\s+(Groups|Curves)\s+([^;\s]+)\s*;`)

// moduleFor is the nginx module that dials a backend of this protocol:
// ingress-nginx renders grpc_pass for GRPCS and proxy_pass for HTTPS.
func moduleFor(protocol string) string {
	if protocol == "GRPCS" {
		return "grpc"
	}
	return "proxy"
}

// snippetRef is a snippet (an annotation or a ConfigMap key) holding raw
// nginx configuration.
type snippetRef struct {
	rel    string
	doc    *ydoc
	parent *yaml.Node // the mapping that holds the key
	key    string     // the key as written
	level  string     // "location", "server" or "http"
	module string     // "proxy" or "grpc": whose directives were looked for
	keyN   *yaml.Node
	val    *yaml.Node
	// When the snippet sets the groups:
	cmd, value string
	line       int
}

func newSnippet(doc *ydoc, rel string, parent, k, v *yaml.Node, key, level, module string) *snippetRef {
	v = deref(v)
	if v == nil || v.Kind != yaml.ScalarNode {
		return nil
	}
	sr := &snippetRef{rel: rel, doc: doc, parent: parent, key: key, level: level, module: module, keyN: k, val: v, line: k.Line}
	for _, m := range confCmdRE.FindAllStringSubmatchIndex(v.Value, -1) {
		if v.Value[m[2]:m[3]] != module {
			continue
		}
		sr.cmd, sr.value = v.Value[m[4]:m[5]], v.Value[m[6]:m[7]]
		sr.line = v.Line + strings.Count(v.Value[:m[0]], "\n")
		if v.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			sr.line++
		}
		break
	}
	return sr
}

// directive is the snippet's group line as written.
func (sr *snippetRef) directive() string {
	return sr.module + "_ssl_conf_command " + sr.cmd + " " + sr.value
}

func (sr *snippetRef) where() string {
	if sr.level == "http" || strings.HasPrefix(sr.key, "http") || !strings.HasPrefix(sr.key, annPrefix) {
		return fmt.Sprintf("`%s` in `%s`", sr.key, sr.rel)
	}
	return fmt.Sprintf("annotation `%s` in `%s`", sr.key, sr.rel)
}

// versionRef is a controller release named in the repository.
type versionRef struct {
	file, text string
	line       int
	version    string
	// upstream: the project's own image (or its chart, which defaults to
	// it), so controllerBuilds applies.
	upstream bool
}

// nginxBackend is what the controller renders for one Ingress's backend.
type nginxBackend struct {
	ann        *yaml.Node // the annotations mapping
	protocol   string     // HTTPS or GRPCS
	module     string     // "proxy" (proxy_pass) or "grpc" (grpc_pass)
	secret     string
	protoKey   *yaml.Node // proxy-ssl-protocols key, when written
	protoVal   *yaml.Node
	protocols  string // rendered proxy_ssl_protocols; "" while nginx's default applies
	ciphers    string // rendered proxy_ssl_ciphers; "" when not rendered
	serverName string // rendered proxy_ssl_server_name; "" when not rendered
	ignored    []string
	snippets   []*snippetRef // snippet annotations on this Ingress
	snippet    *snippetRef   // where the groups are set, if anywhere
	version    *versionRef
	build      *controllerBuild
}

func annotation(ann *yaml.Node, name string) (k, v *yaml.Node, text string, ok bool) {
	k, v = mapGet(ann, annPrefix+name)
	if k == nil {
		return nil, nil, "", false
	}
	return k, deref(v), scalarText(v), true
}

var (
	proxySSLProtocolRE = regexp.MustCompile(`^(TLSv1\.2|TLSv1\.3| )*$`)
	proxySSLCiphersRE  = regexp.MustCompile(`^[A-Za-z0-9\+:\_\-!]*$`)
	onOffRE            = regexp.MustCompile(`^(on|off)$`)
)

// renderProtocols is proxyssl.sortProtocols with the annotation's
// validation: an invalid or empty value gives the default.
func renderProtocols(raw string, written bool) string {
	if !written || !proxySSLProtocolRE.MatchString(raw) {
		return "TLSv1.2"
	}
	var list []string
	for _, p := range strings.Split(raw, " ") {
		if p = strings.TrimSpace(p); p != "" {
			list = append(list, p)
		}
	}
	if len(list) == 0 {
		return "TLSv1.2"
	}
	sort.Strings(list)
	return strings.Join(list, " ")
}

// ingressBackendSite reads one Ingress. It returns nil unless the Ingress
// sends its traffic to the backend over TLS.
func ingressBackendSite(doc *ydoc, rel string, obj *yaml.Node) *site {
	name, ns := scalarText(mapPath(obj, "metadata", "name")), scalarText(mapPath(obj, "metadata", "namespace"))
	return backendSite(doc, rel, mapPath(obj, "metadata", "annotations"), name, "ingress-backend/"+ns+"/"+name)
}

// backendSite reads an Ingress's annotations, from the object or from the
// Helm values a chart copies onto it. It returns nil unless they send the
// traffic to the backend over TLS.
func backendSite(doc *ydoc, rel string, ann *yaml.Node, name, idKey string) *site {
	if ann == nil || ann.Kind != yaml.MappingNode {
		return nil
	}
	bk, _, bp, ok := annotation(ann, "backend-protocol")
	bp = strings.ToUpper(strings.TrimSpace(bp))
	if !ok || (bp != "HTTPS" && bp != "GRPCS") {
		return nil
	}
	nb := &nginxBackend{ann: ann, protocol: bp, module: moduleFor(bp)}
	s := &site{rel: rel, doc: doc, kind: KindNginxBackend, cfg: ann, nb: nb}
	ep := finding.Endpoint{ID: finding.MakeID("k8s-ingress", rel, idKey), Layer: "tls", Stack: "k8s-ingress",
		Direction: finding.Outbound, File: rel, Line: bk.Line, Name: name, GroupsRaw: "library default", TLS13: true, MinTLS: "TLSv1.2",
		TLSLibrary: "OpenSSL",
		Attrs:      map[string]string{"kind": KindNginxBackend, "backend_protocol": bp, "upstream_status": Retired},
		Sources:    []finding.Source{{Role: "upstream", File: rel, Line: bk.Line, Text: annPrefix + "backend-protocol: " + rawValue(doc, bk)}}}

	// For GRPCS the proxy-ssl-* annotations still render, as proxy_ssl_*
	// directives, but grpc_pass reads grpc_ssl_* only: they are ignored.
	if _, _, secret, ok := annotation(ann, "proxy-ssl-secret"); ok && strings.TrimSpace(secret) != "" && nb.module == "proxy" {
		nb.secret = strings.TrimSpace(secret)
		k, v, raw, written := annotation(ann, "proxy-ssl-protocols")
		nb.protoKey, nb.protoVal = k, v
		nb.protocols = renderProtocols(raw, written)
		if written {
			ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: k.Line, Text: annPrefix + "proxy-ssl-protocols: " + rawValue(doc, k)})
		}
		nb.ciphers = "DEFAULT"
		if _, _, c, ok := annotation(ann, "proxy-ssl-ciphers"); ok && c != "" && proxySSLCiphersRE.MatchString(c) {
			nb.ciphers = c
		}
		nb.serverName = "off"
		if _, _, sn, ok := annotation(ann, "proxy-ssl-server-name"); ok && onOffRE.MatchString(sn) {
			nb.serverName = sn
		}
		ep.Attrs["proxy_ssl_secret"] = nb.secret
	} else {
		for i := 0; i+1 < len(ann.Content); i += 2 {
			if k := ann.Content[i].Value; strings.HasPrefix(k, annPrefix+"proxy-ssl-") {
				nb.ignored = append(nb.ignored, strings.TrimPrefix(k, annPrefix))
			}
		}
		if len(nb.ignored) > 0 {
			ep.Attrs["ignored_annotations"] = strings.Join(nb.ignored, ", ")
		}
	}
	for _, sn := range []struct{ key, level string }{{"configuration-snippet", "location"}, {"server-snippet", "server"}} {
		k, v := mapGet(ann, annPrefix+sn.key)
		if k == nil {
			continue
		}
		if sr := newSnippet(doc, rel, ann, k, v, annPrefix+sn.key, sn.level, nb.module); sr != nil {
			nb.snippets = append(nb.snippets, sr)
			if nb.snippet == nil && sr.cmd != "" {
				nb.snippet = sr
			}
		}
	}
	s.ep = ep
	return s
}

// globalSnippets reads the snippet keys of a controller ConfigMap's data or
// a chart's controller.config.
func globalSnippets(doc *ydoc, rel string, cfg *yaml.Node) []*snippetRef {
	var out []*snippetRef
	for _, sn := range []struct{ key, level string }{{"http-snippet", "http"}, {"server-snippet", "server"}, {"location-snippet", "location"}} {
		k, v := mapGet(cfg, sn.key)
		if k == nil {
			continue
		}
		for _, module := range []string{"proxy", "grpc"} {
			if sr := newSnippet(doc, rel, cfg, k, v, sn.key, sn.level, module); sr != nil && sr.cmd != "" {
				out = append(out, sr)
			}
		}
	}
	return out
}

var chartNameRE = regexp.MustCompile(`(^|/)ingress-nginx$`)

// valuesFileRE matches the names Helm values files go by.
var valuesFileRE = regexp.MustCompile(`(?i)^(.*[-_.])?values([-_.].*)?\.ya?ml$`)

// valuesBackends finds, in a Helm values file, every annotations mapping
// that sets an HTTPS or GRPCS backend. The key path (web.ingress) names it;
// scan keeps it only when the chart's templates render that path, or when
// the chart is not in the repository.
func valuesBackends(doc *ydoc, rel string, root *yaml.Node) []*site {
	return inlineValuesBackends(doc, rel, root, "", "ingress-backend/values/")
}

// inlineValuesBackends is valuesBackends for values held under another
// object (a HelmRelease's spec.values): owner prefixes the endpoint name and
// idPrefix keeps the identity distinct per owner.
func inlineValuesBackends(doc *ydoc, rel string, root *yaml.Node, owner, idPrefix string) []*site {
	var out []*site
	var rec func(m *yaml.Node, keys []string)
	rec = func(m *yaml.Node, keys []string) {
		m = deref(m)
		if m == nil || m.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			k, v := m.Content[i], deref(m.Content[i+1])
			if k.Value == "annotations" && len(keys) > 0 {
				p := strings.Join(keys, ".")
				name := p
				if owner != "" {
					name = owner + " " + p
				}
				if s := backendSite(doc, rel, v, name, idPrefix+p); s != nil {
					s.ep.Attrs["values_path"] = p
					out = append(out, s)
				}
				continue
			}
			rec(v, append(append([]string(nil), keys...), k.Value))
		}
	}
	rec(root, nil)
	return out
}

// scanBackends finds Ingress backends, the controller-wide snippets that
// set upstream groups, and the controller releases named in one file.
func scanBackends(rel string, data []byte) (sites []*site, snippets []*snippetRef, versions []versionRef) {
	text := string(data)
	if !strings.Contains(text, "backend-protocol") && !strings.Contains(text, "_ssl_conf_command") && !strings.Contains(text, "ingress-nginx") &&
		!controllerImageRE.MatchString(text) {
		return nil, nil, nil
	}
	parse := parseYAML
	templated := isChartTemplate(rel, data)
	if templated {
		parse = parseTemplate
	}
	doc, err := parse(data)
	if err != nil {
		return nil, nil, nil
	}
	if templated {
		defer func() {
			for _, s := range sites {
				s.ep.Attrs["helm_template"] = "true"
				s.ep.Attrs["helm_note"] = "This Ingress is Helm template text: it was read with its template actions masked, so what they render (names, conditions, annotations added from values) was not evaluated, and the chart was not rendered."
			}
		}()
	}
	var object func(obj *yaml.Node)
	object = func(obj *yaml.Node) {
		kind, api := scalarText(mapPath(obj, "kind")), scalarText(mapPath(obj, "apiVersion"))
		switch {
		case kind == "List":
			if items := mapPath(obj, "items"); items != nil {
				for _, it := range items.Content {
					object(deref(it))
				}
			}
		case kind == "Ingress" && (strings.HasPrefix(api, "networking.k8s.io/") || strings.HasPrefix(api, "extensions/")):
			if s := ingressBackendSite(doc, rel, obj); s != nil {
				sites = append(sites, s)
			}
		case kind == "HelmRelease" && strings.HasPrefix(api, "helm.toolkit.fluxcd.io/"):
			name, ns := scalarText(mapPath(obj, "metadata", "name")), scalarText(mapPath(obj, "metadata", "namespace"))
			chart := scalarText(mapPath(obj, "spec", "chart", "spec", "chart"))
			sites = append(sites, releaseValues(doc, rel, mapPath(obj, "spec", "values"), name, ns, "HelmRelease", chart)...)
		case kind == "Application" && strings.HasPrefix(api, "argoproj.io/"):
			name, ns := scalarText(mapPath(obj, "metadata", "name")), scalarText(mapPath(obj, "metadata", "namespace"))
			srcs := []*yaml.Node{mapPath(obj, "spec", "source")}
			if l := mapPath(obj, "spec", "sources"); l != nil {
				srcs = append(srcs, l.Content...)
			}
			for _, src := range srcs {
				src = deref(src)
				if src == nil {
					continue
				}
				chart := scalarText(mapPath(src, "chart"))
				if chart == "" {
					chart = scalarText(mapPath(src, "path"))
				}
				sites = append(sites, releaseValues(doc, rel, mapPath(src, "helm", "valuesObject"), name, ns, "Application", chart)...)
			}
		case kind == "ConfigMap" && api == "v1":
			if cfg := mapPath(obj, "data"); cfg != nil && cfg.Kind == yaml.MappingNode {
				snippets = append(snippets, globalSnippets(doc, rel, cfg)...)
			}
		}
	}
	for _, root := range doc.roots() {
		if root.Kind != yaml.MappingNode {
			continue
		}
		if hasKey(root, "kind") && hasKey(root, "apiVersion") {
			object(root)
		} else if valuesFileRE.MatchString(path.Base(rel)) {
			sites = append(sites, valuesBackends(doc, rel, root)...)
		} else if strings.HasPrefix(path.Base(rel), "helmfile") {
			// helmfile: releases[].values holds file names and inline mappings.
			if rs := mapPath(root, "releases"); rs != nil && rs.Kind == yaml.SequenceNode {
				for _, r := range rs.Content {
					r = deref(r)
					vs := mapPath(r, "values")
					if vs == nil || vs.Kind != yaml.SequenceNode {
						continue
					}
					name, ns, chart := scalarText(mapPath(r, "name")), scalarText(mapPath(r, "namespace")), scalarText(mapPath(r, "chart"))
					for _, v := range vs.Content {
						sites = append(sites, releaseValues(doc, rel, v, name, ns, "helmfile release", chart)...)
					}
				}
			}
		}
		walk(root, func(n *yaml.Node, _ []*yaml.Node) {
			if n.Kind != yaml.MappingNode {
				return
			}
			if _, img := mapGet(n, "image"); img != nil && img.Kind == yaml.ScalarNode {
				if m := controllerImageRE.FindStringSubmatch(img.Value); m != nil {
					versions = append(versions, versionRef{rel, img.Value, img.Line, m[1], upstreamImage(img.Value)})
				}
			}
			// A chart reference: helmfile and HelmRelease (chart, version),
			// Argo CD (chart, targetRevision), Chart.yaml dependencies
			// (name, repository, version).
			chart := scalarText(mapPath(n, "chart"))
			if !chartNameRE.MatchString(chart) && !(scalarText(mapPath(n, "name")) == "ingress-nginx" && strings.Contains(scalarText(mapPath(n, "repository")), "ingress-nginx")) {
				chart = ""
			} else if chart == "" {
				chart = "ingress-nginx"
			}
			if chart != "" {
				for _, key := range []string{"version", "targetRevision"} {
					if k, v := mapGet(n, key); k != nil {
						if c := chartController(scalarText(v)); c != "" {
							versions = append(versions, versionRef{rel, "chart " + chart + " " + scalarText(v), k.Line, c, true})
						}
					}
				}
			}
			ck, cfg := mapGet(mapPath(n, "controller"), "config")
			if cfg = deref(cfg); ck != nil && cfg != nil && cfg.Kind == yaml.MappingNode {
				snippets = append(snippets, globalSnippets(doc, rel, cfg)...)
			}
		})
	}
	return sites, snippets, versions
}

// attachBackends completes the backend sites with what other files say:
// the controller release and a controller-wide snippet that sets groups.
func attachBackends(sites []*site, snippets []*snippetRef, versions []versionRef) {
	distinct := map[string]bool{}
	for _, v := range versions {
		distinct[v.version] = true
	}
	for _, s := range sites {
		nb, ep := s.nb, &s.ep
		var mine []*snippetRef
		globalValues := map[string]bool{}
		for _, sr := range snippets {
			if sr.module == nb.module {
				mine = append(mine, sr)
				globalValues[sr.value] = true
			}
		}
		for i := range versions {
			if versions[i].file == s.rel && nb.version == nil {
				nb.version = &versions[i]
			}
		}
		if nb.version == nil && len(distinct) == 1 {
			nb.version = &versions[0]
		}
		if nb.version != nil {
			ep.StackVersion = nb.version.version
			ep.Attrs["controller_version"] = nb.version.version
			ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: nb.version.file, Line: nb.version.line, Text: nb.version.text})
			if b, ok := controllerBuilds[nb.version.version]; ok && nb.version.upstream {
				nb.build = &b
				ep.LibraryVersion = b.openssl
				ep.Attrs["controller_build"] = fmt.Sprintf("Alpine %s, nginx %s, OpenSSL %s", b.alpine, b.nginx, b.openssl)
			} else if strings.HasPrefix(nb.version.version, "0.") {
				// Retired 0.x releases: no rig image, but the library is known.
				ep.LibraryVersion = controllerLibrary(nb.version.version, nb.version.text)
				ep.Attrs["controller_build"] = "a retired 0.x release, " + oldControllerNote(nb.version.version)
			}
		}
		if ep.LibraryVersion == "" {
			ep.Attrs["library_note"] = "the controller's OpenSSL version is not known from these files. " + firstHybridReleases
		}
		if nb.snippet == nil && len(mine) > 0 {
			if len(globalValues) == 1 {
				nb.snippet = mine[0]
			} else {
				ep.Attrs["snippet_note"] = "several controller-wide snippets set " + nb.module + "_ssl_conf_command with different lists; which applies was not worked out"
			}
		}
		if sr := nb.snippet; sr != nil {
			ep.GroupsSet, ep.GroupsRaw = true, sr.value
			ep.Groups, ep.Tiers = stack.ParseOpenSSLGroups(sr.value)
			ep.Sources = append(ep.Sources, finding.Source{Role: "groups", File: sr.rel, Line: sr.line, Text: sr.directive() + " (" + sr.key + ")"})
		}
		// Protocols: the annotation when proxy-ssl-secret is set, otherwise
		// the default of the controller's nginx.
		switch {
		case nb.secret != "":
			ep.TLS13 = strings.Contains(nb.protocols, "TLSv1.3")
			ep.MinTLS = strings.Fields(nb.protocols)[0]
		case nb.build != nil:
			p := nginxDefaultProtocols(nb.build.nginx)
			ep.TLS13 = strings.Contains(p, "TLSv1.3")
		}
	}
}

// --- rig ---

// backendPort is where the rig's nginx takes the requests it proxies; it
// listens on the container's loopback address only.
const backendPort = 15998

var backendReady = []string{"bash", "-c", fmt.Sprintf("exec 3<>/dev/tcp/127.0.0.1/%d", backendPort)}

// backendConnect sends one request through nginx, naming the test server
// (host:port, the first argument) and the name on its certificate (the
// second). The test server completes the handshake and closes without an
// HTTP answer, so nginx answers 502; what counts is the ClientHello the
// test server recorded. The script fails only when nginx does not answer.
var backendConnect = []string{"bash", "-c", fmt.Sprintf(`exec 3<>/dev/tcp/127.0.0.1/%d || exit 1
printf 'GET / HTTP/1.1\r\nHost: pledge-client\r\nX-Pledge-Upstream: %%s\r\nX-Pledge-Name: %%s\r\nConnection: close\r\n\r\n' "$1" "$2" >&3
timeout 15 cat <&3
exit 0`, backendPort), "pledge-connect"}

func (s *site) backendRig(ep finding.Endpoint) ([]*stack.Rig, error) {
	nb := s.nb
	mod := nb.module
	img := nginx.DefaultImage
	if t := ep.Attrs["test_image"]; t != "" {
		img = t
	}
	var carried []string
	var loc, http strings.Builder
	directive := func(b *strings.Builder, name, value string) error {
		if !safeValue.MatchString(value) {
			return &stack.ErrNoRig{Reason: fmt.Sprintf("the value %q for %s is not a plain list, so it was not put into a test configuration. No handshake was run.", value, name)}
		}
		fmt.Fprintf(b, "            %s %s;\n", name, value)
		carried = append(carried, name+" "+value)
		return nil
	}
	protocols := nb.protocols
	if protocols == "" && nb.build != nil {
		protocols = nginxDefaultProtocols(nb.build.nginx)
	}
	if protocols != "" {
		if err := directive(&loc, mod+"_ssl_protocols", protocols); err != nil {
			return nil, err
		}
	}
	if nb.ciphers != "" {
		if err := directive(&loc, "proxy_ssl_ciphers", nb.ciphers); err != nil {
			return nil, err
		}
	}
	if nb.serverName != "" {
		if err := directive(&loc, "proxy_ssl_server_name", nb.serverName); err != nil {
			return nil, err
		}
	}
	if sr := nb.snippet; sr != nil {
		b := &loc
		if sr.level == "http" {
			b = &http
		}
		if err := directive(b, mod+"_ssl_conf_command", sr.cmd+" "+sr.value); err != nil {
			return nil, err
		}
	}
	pass := "proxy_pass https://$http_x_pledge_upstream;"
	if mod == "grpc" {
		pass = "grpc_pass grpcs://$http_x_pledge_upstream;"
	}
	conf := `# Generated by Pledge for testing only. Never written to the repository.
pid /tmp/pledge-nginx.pid;
error_log stderr notice;
events {}
http {
    access_log off;
    client_body_temp_path /tmp/pledge-client-body;
    proxy_temp_path /tmp/pledge-proxy;
    fastcgi_temp_path /tmp/pledge-fastcgi;
    ` + mod + `_ssl_session_reuse off;
` + strings.ReplaceAll(http.String(), "            ", "    ") + `    server {
        listen 127.0.0.1:` + strconv.Itoa(backendPort) + `;
        location / {
            ` + pass + `
            ` + mod + `_ssl_verify on;
            ` + mod + `_ssl_verify_depth 2;
            ` + mod + `_ssl_trusted_certificate /pledge/roots.pem;
            ` + mod + `_ssl_name $http_x_pledge_name;
            ` + mod + `_connect_timeout 5s;
            ` + mod + `_read_timeout 15s;
` + loc.String() + `        }
    }
}
`
	const path = "/pledge/nginx-backend.conf"
	what := "nginx's default " + mod + "_ssl_protocols"
	if len(carried) > 0 {
		what = strings.Join(carried, "; ")
	}
	note := ""
	switch {
	case mod == "grpc":
		note += " The backend protocol is GRPCS, which the controller dials with grpc_pass grpcs:// and no grpc_ssl_* directive of its own, so nginx's grpc_ssl_* defaults apply."
		if len(nb.ignored) > 0 {
			note += " The proxy-ssl-* annotations render as proxy_ssl_* directives, which grpc_pass does not read, so the controller's connection ignores " + strings.Join(nb.ignored, ", ") + "."
		}
		note += " The rig's request reached nginx over HTTP/1.1, which grpc_pass forwards over HTTP/2; the handshake does not depend on it."
	case nb.secret != "":
		note += " proxy-ssl-secret is set, so the controller renders proxy_ssl_protocols and proxy_ssl_ciphers; that assumes the Secret holds ca.crt, as the annotation requires."
	case len(nb.ignored) > 0:
		note += " proxy-ssl-secret is not set, so the controller ignores " + strings.Join(nb.ignored, ", ") + " and nginx's defaults apply."
	}
	if protocols != "" && nb.secret == "" && nb.build != nil {
		note += fmt.Sprintf(" The protocol list is nginx %s's default, written out because the stock image's nginx has another.", nb.build.nginx)
	}
	if nb.snippet != nil {
		note += " Of " + nb.snippet.where() + " only the " + mod + "_ssl_conf_command line was carried."
	}
	note += fmt.Sprintf(" The backend's address, the client certificate and certificate verification were replaced: nginx proxied each request to the test server it named and trusted the test servers' throwaway CA; session reuse was turned off so each handshake is a full one. A request to a plain-HTTP server added on 127.0.0.1:%d was proxied to each of Pledge's test servers, which recorded the ClientHello nginx sent. No backend the application talks to was contacted.", backendPort)
	rig := func(image, first string) *stack.Rig {
		return &stack.Rig{
			Image: image,
			Files: []stack.FileMount{
				{Container: path, Content: []byte(conf)},
				{Container: "/pledge/roots.pem", Cert: "roots"},
			},
			Cmd:        []string{"nginx", "-c", path, "-g", "daemon off;"},
			ConfigTest: []string{"nginx", "-t", "-c", path},
			ServerName: "pledge-throwaway.test",
			// No VersionCmd: the release table, not the container, names the
			// controller's library.
			Client: &stack.ClientRig{Ready: backendReady, Connect: backendConnect},
			Notes:  []string{first + note},
		}
	}
	var rigs []*stack.Rig
	if ci := controllerTestImage(ep, nb.version, nb.build); ci != "" {
		rigs = append(rigs, rig(ci, fmt.Sprintf("controller: tested the backend TLS that ingress-nginx renders for Ingress %s (%s) as nginx %s directives on the controller's own image %s (nginx %s, OpenSSL %s): %s. Its nginx binary and OpenSSL ran; its Go process and templates did not.", s.ep.Name, s.rel, mod, ci, nb.build.nginx, nb.build.openssl, what)))
	}
	rigs = append(rigs, rig(img, fmt.Sprintf("extract: tested the backend TLS that ingress-nginx renders for Ingress %s (%s) as nginx %s directives on stock %s: %s. The controller itself was not started, so its nginx build and OpenSSL were not tested.", s.ep.Name, s.rel, mod, img, what)))
	return rigs, nil
}

// controllerTestImage is the released controller image to run a rig on:
// the release the repository names, when it is a published image in the
// measured table. A rig on it runs the controller's own nginx and OpenSSL;
// the stock rig after it is the fallback when the image cannot be pulled.
// PLEDGE_K8S_STOCK_ONLY=1 turns it off.
func controllerTestImage(ep finding.Endpoint, v *versionRef, b *controllerBuild) string {
	if ep.Attrs["test_image"] != "" || v == nil || b == nil || !v.upstream || os.Getenv("PLEDGE_K8S_STOCK_ONLY") == "1" {
		return ""
	}
	return "registry.k8s.io/ingress-nginx/controller:v" + v.version
}

// --- recipe ---

// editBackend re-reads the site, lets fn change one file, checks that the
// result still parses, and writes it.
func editBackend(r *repo.Repo, id string, fn func(s *site) (rel string, doc *ydoc, out []byte, err error)) (bool, error) {
	s, err := findSite(r, id)
	if err != nil {
		return false, err
	}
	rel, doc, out, err := fn(s)
	if err != nil {
		return false, fmt.Errorf("k8s-ingress: %s: %w", rel, err)
	}
	if out == nil || string(out) == string(doc.data) || (doc.orig != nil && string(out) == string(doc.orig)) {
		return false, nil
	}
	check := out
	if doc.orig != nil {
		check = maskTemplate(out)
	}
	if _, err := parseYAML(check); err != nil {
		return false, fmt.Errorf("k8s-ingress: edit to %s produced invalid YAML: %w", rel, err)
	}
	return true, r.Write(rel, out)
}

// blockEnd returns the offset just past the last content line of a block
// scalar whose key is keyN.
func (d *ydoc) blockEnd(keyN, val *yaml.Node) (end int, indent string, ok bool) {
	keyIndent := keyN.Column - 1
	end = -1
	for i := val.Line; i < len(d.lines); i++ { // d.lines[i] is line i+1
		start := d.lines[i]
		stop := len(d.data)
		if i+1 < len(d.lines) {
			stop = d.lines[i+1]
		}
		line := string(d.data[start:stop])
		trimmed := strings.TrimLeft(line, " ")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line)-len(trimmed) <= keyIndent {
			break
		}
		if indent == "" {
			indent = line[:len(line)-len(trimmed)]
		}
		end = stop
	}
	if end < 0 {
		return 0, "", false
	}
	return end, indent, true
}

// setSnippetGroups changes the group list of the proxy_ or grpc_ssl_conf_command
// line in a snippet, in place.
func setSnippetGroups(sr *snippetRef, want string) ([]byte, error) {
	d := sr.doc
	start := d.off(sr.val)
	end := len(d.data)
	if next := nextKeyOffset(d, sr.parent, sr.keyN); next > start {
		end = next
	}
	if start < 0 || start > end {
		return nil, fmt.Errorf("line %d: cannot locate the snippet", sr.keyN.Line)
	}
	for _, m := range confCmdRE.FindAllSubmatchIndex(d.data[start:end], -1) {
		if string(d.data[start+m[2]:start+m[3]]) == sr.module && string(d.data[start+m[6]:start+m[7]]) == sr.value {
			return d.splice(start+m[6], start+m[7], want), nil
		}
	}
	return nil, fmt.Errorf("line %d: the %s_ssl_conf_command line is not written verbatim in the file, so it cannot be edited in place", sr.line, sr.module)
}

func nextKeyOffset(d *ydoc, parent, key *yaml.Node) int {
	parent = deref(parent)
	if parent == nil {
		return -1
	}
	for i := 0; i+2 < len(parent.Content); i += 2 {
		if parent.Content[i] == key {
			return d.lineStart(d.off(parent.Content[i+2]))
		}
	}
	return -1
}

// appendToSnippet adds a line at the end of a block-literal snippet.
func appendToSnippet(sr *snippetRef, line string) ([]byte, error) {
	if sr.val.Style&yaml.LiteralStyle == 0 {
		return nil, fmt.Errorf("line %d: %s is not a block literal (|), so a line cannot be added without rewriting it", sr.keyN.Line, sr.key)
	}
	end, indent, ok := sr.doc.blockEnd(sr.keyN, sr.val)
	if !ok {
		return nil, fmt.Errorf("line %d: %s is empty", sr.keyN.Line, sr.key)
	}
	text := indent + line + "\n"
	if end > 0 && sr.doc.data[end-1] != '\n' {
		text = "\n" + text
	}
	return sr.doc.splice(end, end, text), nil
}

// noRouteReason explains why nothing in the repository can set the groups.
func noRouteReason(s *site, kx policy.KX) string {
	nb := s.nb
	var b strings.Builder
	if nb.module == "grpc" {
		b.WriteString("This is a GRPCS backend, which ingress-nginx dials with grpc_pass grpcs://, rendering no grpc_ssl_* directive at all; the proxy-ssl-* annotations render proxy_ssl_* directives, which grpc_pass does not read (" + ingressNginxSource + "). ")
		b.WriteString("The only route is raw nginx configuration, `grpc_ssl_conf_command Groups " + stack.OpenSSLGroups(kx) + ";`, in a configuration-snippet or server-snippet annotation, which the controller drops unless allow-snippet-annotations is \"true\" and annotations-risk-level is \"Critical\" (the defaults are false and High), or in the controller ConfigMap's http-snippet, which applies to every GRPCS backend. This Ingress has no snippet to add it to, and Pledge does not add a raw snippet on its own. ")
	} else {
		b.WriteString("ingress-nginx has no annotation or ConfigMap key that sets the key exchange groups of the connection to the backend: the proxy-ssl-* annotations set only the client certificate and CA, ciphers, protocols, verification, name and SNI, and only when proxy-ssl-secret is set, and the controller's template renders no proxy_ssl_conf_command (" + ingressNginxSource + "). ")
		b.WriteString("The only route is raw nginx configuration, `proxy_ssl_conf_command Groups " + stack.OpenSSLGroups(kx) + ";`, in a configuration-snippet or server-snippet annotation, which the controller drops unless allow-snippet-annotations is \"true\" and annotations-risk-level is \"Critical\" (the defaults are false and High), or in the controller ConfigMap's http-snippet, which applies to every backend. This Ingress has no snippet to add it to, and Pledge does not add a raw snippet on its own. ")
	}
	switch {
	case nb.build != nil && nb.build.openssl == "3.5":
		fmt.Fprintf(&b, "The controller named in this repository (v%s, %s) is built with OpenSSL 3.5, which offers the hybrid by default whenever TLS 1.3 is allowed to the backend; its default list (X25519MLKEM768, then X25519, P-256 and other classical groups) is not the %s profile's. ", nb.version.version, s.ep.Attrs["controller_build"], kx.Profile)
	case nb.build != nil:
		fmt.Fprintf(&b, "The controller named in this repository (v%s) is built with OpenSSL %s, which has no ML-KEM, so it cannot offer the hybrid whatever its configuration. ", nb.version.version, nb.build.openssl)
	default:
		b.WriteString("Which controller release runs is not known from this repository. " + firstHybridReleases + " An OpenSSL 3.5 controller offers the hybrid by default whenever TLS 1.3 is allowed to the backend, but with its default list, not the profile's. ")
	}
	if !s.ep.TLS13 && nb.secret != "" {
		if nb.protoKey != nil {
			fmt.Fprintf(&b, "Here proxy-ssl-protocols renders as %q", nb.protocols)
		} else {
			b.WriteString("Here proxy-ssl-secret is set without proxy-ssl-protocols, so the controller renders `proxy_ssl_protocols TLSv1.2`")
		}
		b.WriteString(", which keeps TLS 1.3, and with it the hybrid, off for this backend. Adding TLSv1.3 to proxy-ssl-protocols is a supported change, but it would not bring the offered list to the profile's.")
	}
	if p := s.ep.Attrs["values_path"]; p != "" {
		fmt.Fprintf(&b, " This Ingress's annotations are Helm values (`%s.annotations` in `%s`); a snippet, if the cluster allows one, belongs there.", p, s.rel)
	}
	return strings.TrimSpace(b.String())
}

func fixNginxBackend(r *repo.Repo, s *site, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	nb := s.nb
	where := "`" + s.rel + "`"
	mod := nb.module
	if lib := s.ep.LibraryVersion; lib != "" {
		if ok, known := finding.LibrarySupportsHybrid("OpenSSL", lib); known && !ok {
			return nil, &stack.Blocked{
				Reason: fmt.Sprintf("The ingress-nginx controller named in this repository (v%s, %s; from %s) is built with OpenSSL %s, which has no ML-KEM, so no setting can make it offer the hybrid to the backend. %s Moving the controller is a cluster change Pledge does not make. %s",
					nb.version.version, s.ep.Attrs["controller_build"], nb.version.text, lib, firstHybridReleases, Retired),
				Tried: []string{"looked up the controller release's base image in kubernetes/ingress-nginx"},
			}
		}
	}
	want := stack.OpenSSLGroups(kx)
	route := nb.snippet
	appendTo := (*snippetRef)(nil)
	if route == nil {
		for _, sr := range nb.snippets {
			if sr.val.Style&yaml.LiteralStyle != 0 {
				appendTo = sr
				break
			}
		}
		if appendTo == nil {
			return nil, &stack.Blocked{Reason: noRouteReason(s, kx), Tried: []string{"looked for an annotation or ConfigMap key of ingress-nginx that sets upstream groups", "looked for a snippet on this Ingress or in the controller's ConfigMap to put proxy_ssl_conf_command in"}}
		}
	}
	if kx.TLS12 == "disable" && nb.secret == "" && (route == nil || route.level == "http") && appendTo == nil {
		return nil, &stack.Blocked{Reason: "The policy disables TLS 1.2, and ingress-nginx renders no " + mod + "_ssl_protocols for this backend. The only place to restrict it is a snippet on this Ingress, and it has none."}
	}

	ch := &stack.Change{}
	files := map[string]bool{}
	// Groups.
	if route != nil {
		old := route.value
		did, err := editBackend(r, ep.ID, func(s *site) (string, *ydoc, []byte, error) {
			sr := s.nb.snippet
			if sr == nil {
				return s.rel, s.doc, nil, fmt.Errorf("the snippet that sets the groups is gone")
			}
			if sr.value == want {
				return sr.rel, sr.doc, nil, nil
			}
			out, err := setSnippetGroups(sr, want)
			return sr.rel, sr.doc, out, err
		})
		if err != nil {
			return nil, err
		}
		if did {
			files[route.rel] = true
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `%s_ssl_conf_command %s` to `%s` in %s (was `%s`).", mod, route.cmd, want, route.where(), old))
			if route.level == "http" || !strings.HasPrefix(route.key, annPrefix) {
				ch.Notes = append(ch.Notes, fmt.Sprintf("%s is controller-wide: the new list applies to the backend connections of every Ingress this controller serves, not only %s.", route.where(), s.ep.Name))
			}
		}
	} else {
		key := appendTo.key
		did, err := editBackend(r, ep.ID, func(s *site) (string, *ydoc, []byte, error) {
			for _, sr := range s.nb.snippets {
				if sr.key == key {
					out, err := appendToSnippet(sr, mod+"_ssl_conf_command Groups "+want+";")
					return sr.rel, sr.doc, out, err
				}
			}
			return s.rel, s.doc, nil, fmt.Errorf("the %s annotation is gone", key)
		})
		if err != nil {
			return nil, err
		}
		if did {
			files[s.rel] = true
			ch.Steps = append(ch.Steps, fmt.Sprintf("Added `%s_ssl_conf_command Groups %s;` to the existing %s annotation in %s.", mod, want, strings.TrimPrefix(key, annPrefix), where))
			ch.Notes = append(ch.Notes, "ingress-nginx has no annotation for upstream key exchange groups, so the change goes into the snippet this Ingress already uses. Snippet annotations take effect only while the controller allows them (allow-snippet-annotations \"true\" and annotations-risk-level \"Critical\"); the existing snippet on this Ingress suggests it does, but the controller's settings were not seen.")
		}
	}
	// Protocols.
	if nb.secret != "" {
		value := ""
		switch {
		case kx.TLS12 == "disable" && nb.protocols != "TLSv1.3":
			value = "TLSv1.3"
		case kx.TLS12 != "disable" && !s.ep.TLS13:
			value = "TLSv1.2 TLSv1.3"
		}
		if value != "" {
			did, err := editBackend(r, ep.ID, func(s *site) (string, *ydoc, []byte, error) {
				if s.nb.protoVal != nil {
					if s.nb.protoVal.Value == value {
						return s.rel, s.doc, nil, nil
					}
					out, err := s.doc.setScalar(s.nb.protoVal, value)
					return s.rel, s.doc, out, err
				}
				out, err := s.doc.addKey(s.nb.ann, annPrefix+"proxy-ssl-protocols", yq(value, '"'))
				return s.rel, s.doc, out, err
			})
			if err != nil {
				return nil, err
			}
			if did {
				files[s.rel] = true
				ch.Steps = append(ch.Steps, fmt.Sprintf("Set the `proxy-ssl-protocols` annotation to `%s` in %s (rendered before: `%s`).", value, where, nb.protocols))
			}
		}
	} else if kx.TLS12 == "disable" {
		key := ""
		if appendTo != nil {
			key = appendTo.key
		} else if route != nil && route.level != "http" && strings.HasPrefix(route.key, annPrefix) {
			key = route.key
		}
		did, err := editBackend(r, ep.ID, func(s *site) (string, *ydoc, []byte, error) {
			for _, sr := range s.nb.snippets {
				if sr.key == key {
					if strings.Contains(sr.val.Value, mod+"_ssl_protocols TLSv1.3;") {
						return sr.rel, sr.doc, nil, nil
					}
					out, err := appendToSnippet(sr, mod+"_ssl_protocols TLSv1.3;")
					return sr.rel, sr.doc, out, err
				}
			}
			return s.rel, s.doc, nil, fmt.Errorf("no snippet on this Ingress to restrict the protocols in")
		})
		if err != nil {
			return nil, err
		}
		if did {
			files[s.rel] = true
			ch.Steps = append(ch.Steps, fmt.Sprintf("Added `%s_ssl_protocols TLSv1.3;` to the %s annotation in %s, because the policy disables TLS 1.2.", mod, strings.TrimPrefix(key, annPrefix), where))
		}
	}
	if len(ch.Steps) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	for f := range files {
		ch.Files = append(ch.Files, f)
	}
	sort.Strings(ch.Files)
	if t := s.ep.Attrs["helm_template"]; t != "" {
		ch.Notes = append(ch.Notes, fmt.Sprintf("The change is in the chart's values: `%s` copies `%s.annotations` onto the Ingress. The chart was not rendered with helm.", t, s.ep.Attrs["values_path"]))
	} else if n := s.ep.Attrs["helm_note"]; n != "" {
		ch.Notes = append(ch.Notes, n)
	}
	ch.Summary = fmt.Sprintf("Sets the key exchange of ingress-nginx's connection to the backend of %s to %s under the %s profile.", s.ep.Name, want, kx.Profile)
	if mod == "grpc" {
		ch.Notes = append(ch.Notes, "This is a GRPCS backend: ingress-nginx dials it with grpc_pass, so the groups are set with grpc_ssl_conf_command; the proxy-ssl-* annotations do not reach this connection.")
	}
	ch.Notes = append(ch.Notes,
		"The ingress-nginx controller's Go process was not started. The rendered proxy directives were tested on the controller's own image when the repository names a published release and the image could be pulled, otherwise on a stock nginx built with OpenSSL 3.5; the rig note says which. The controller's own nginx accepts this group list only if it is built with OpenSSL 3.5 or newer: "+firstHybridReleases+" An older build rejects the configuration and keeps serving the previous one. Check `nginx -V` in the controller pod before merging.",
		stack.OutboundNote, Retired)
	ch.Affected = append(stack.AffectedClients(fc.Baseline, kx), stack.AffectedServersOpenSSL(fc.Baseline, kx)...)
	return ch, nil
}

// releaseValues reads the values a Flux HelmRelease or an Argo CD
// Application passes to a chart inline.
func releaseValues(doc *ydoc, rel string, values *yaml.Node, name, ns, kind, chart string) []*site {
	values = deref(values)
	if values == nil || values.Kind != yaml.MappingNode {
		return nil
	}
	out := inlineValuesBackends(doc, rel, values, name, "ingress-backend/"+strings.ToLower(kind)+"/"+ns+"/"+name+"/")
	for _, s := range out {
		s.ep.Attrs["helm_release"] = kind + " " + name
		c := "its chart"
		if chart != "" {
			c = "chart `" + chart + "`"
		}
		s.ep.Attrs["helm_note"] = fmt.Sprintf("These are values the %s %s passes to %s, which is not in the repository; Pledge assumes the chart copies `%s.annotations` onto an Ingress, which was not checked.", kind, name, c, s.ep.Attrs["values_path"])
	}
	return out
}

// chartBackends keeps the values backends a chart renders. A values file in
// a chart directory (one with Chart.yaml) counts only when a template of that
// chart reads <path>.annotations; the endpoint then names the chart and the
// template line. A values file outside a chart is kept with a note, since the
// chart that reads it is not in the repository.
func chartBackends(r *repo.Repo, sites []*site) []*site {
	files := r.Files()
	var out []*site
	for _, s := range sites {
		p := s.ep.Attrs["values_path"]
		if p == "" || s.ep.Attrs["helm_release"] != "" {
			out = append(out, s)
			continue
		}
		dir := path.Dir(s.rel)
		chart, err := r.Read(path.Join(dir, "Chart.yaml"))
		if err != nil {
			s.ep.Attrs["helm_note"] = fmt.Sprintf("These are Helm values for a chart that is not in the repository; Pledge assumes the chart copies `%s.annotations` onto an Ingress, which was not checked.", p)
			out = append(out, s)
			continue
		}
		ref := regexp.MustCompile(`\.Values\.` + regexp.QuoteMeta(p) + `\.annotations\b`)
		found := false
		for _, f := range files {
			if found || !strings.HasPrefix(f, path.Join(dir, "templates")+"/") {
				continue
			}
			data, err := r.Read(f)
			if err != nil {
				continue
			}
			for i, line := range strings.Split(string(data), "\n") {
				if ref.MatchString(line) {
					s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "template", File: f, Line: i + 1, Text: strings.TrimSpace(line)})
					s.ep.Attrs["helm_template"] = f
					found = true
					break
				}
			}
		}
		if !found {
			continue
		}
		if m := regexp.MustCompile(`(?m)^name:\s*["']?([A-Za-z0-9._-]+)`).FindSubmatch(chart); m != nil {
			s.ep.Name = string(m[1]) + " " + p
		}
		out = append(out, s)
	}
	return out
}

var (
	helmCmdRE     = regexp.MustCompile(`\bhelm\s+(?:upgrade\s+(?:--install|-i)|install|template)\b`)
	helmVersionRE = regexp.MustCompile(`--version(?:=|\s+)("[^"]*"|'[^']*'|\S+)`)
	shellVarRE    = regexp.MustCompile(`^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$`)
	shellAssignRE = regexp.MustCompile(`^\s*(?:export\s+|readonly\s+|local\s+)?([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S+)\s*(?:#.*)?$`)
	shellDefRE    = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}$`)
	nginxChartRE  = regexp.MustCompile(`(^|\s)ingress-nginx/ingress-nginx(\s|$)`)
)

// scanScriptVersions finds the ingress-nginx chart release a shell script
// installs: helm upgrade --install / install / template with the chart
// ingress-nginx/ingress-nginx and --version. Backslash continuations are
// joined. A version given as a variable is resolved from an assignment in
// the same script, VAR=4.11.3 or VAR="${VAR:-4.11.3}" (the default; an
// environment override is not visible).
func scanScriptVersions(rel string, data []byte) []versionRef {
	text := string(data)
	if !strings.Contains(text, "ingress-nginx/ingress-nginx") {
		return nil
	}
	lines := strings.Split(text, "\n")
	vars := map[string]string{}
	for _, l := range lines {
		if m := shellAssignRE.FindStringSubmatch(l); m != nil {
			v := strings.Trim(m[2], `"'`)
			if d := shellDefRE.FindStringSubmatch(v); d != nil {
				v = d[1]
			}
			vars[m[1]] = v
		}
	}
	var out []versionRef
	for i := 0; i < len(lines); i++ {
		start := i
		cmd := lines[i]
		for strings.HasSuffix(strings.TrimRight(cmd, " \t"), "\\") && i+1 < len(lines) {
			i++
			cmd = strings.TrimSuffix(strings.TrimRight(cmd, " \t"), "\\") + " " + lines[i]
		}
		if strings.HasPrefix(strings.TrimSpace(cmd), "#") || !helmCmdRE.MatchString(cmd) || !nginxChartRE.MatchString(cmd) {
			continue
		}
		m := helmVersionRE.FindStringSubmatch(cmd)
		if m == nil {
			continue
		}
		raw := strings.Trim(m[1], `"'`)
		v := raw
		if sv := shellVarRE.FindStringSubmatch(raw); sv != nil {
			v = vars[sv[1]]
		}
		c := chartController(v)
		if c == "" {
			continue
		}
		line := start + 1
		for j := start; j <= i; j++ {
			if strings.Contains(lines[j], "--version") {
				line = j + 1
				break
			}
		}
		what := "chart ingress-nginx " + v + " (helm --version in a script"
		if raw != v {
			what += ", " + raw + " defaulting to " + v
		}
		out = append(out, versionRef{rel, what + ")", line, c, true})
	}
	return out
}
