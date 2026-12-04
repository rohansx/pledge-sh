package apache

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// DefaultImage runs configuration that names no image of its own.
const DefaultImage = "httpd:2.4"

const probeConf = "/pledge/probe.conf"

var (
	httpdVerRE = regexp.MustCompile(`Server version: Apache/(\S+)`)
	opensslRE  = regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]*)`)
)

// versionCmd prints the httpd version and the OpenSSL it runs with. httpd
// itself does not print its TLS library, so the openssl tool is asked, and
// where an image has none, the version string inside libcrypto.
var versionCmd = []string{"sh", "-c", `(httpd -v 2>/dev/null || apache2 -v 2>/dev/null); ` +
	`openssl version 2>/dev/null || grep -aoh 'OpenSSL [0-9][0-9.]*[a-z]* [0-9][0-9]* [A-Z][a-z]* [0-9]*' ` +
	`/usr/lib/*/libcrypto.so.* /usr/lib/libcrypto.so.* /lib/*/libcrypto.so.* /usr/lib64/libcrypto.so.* 2>/dev/null | head -n 1`}

func parseVersion(out string) stack.LiveFacts {
	var lf stack.LiveFacts
	if m := httpdVerRE.FindStringSubmatch(out); m != nil {
		lf.StackVersion = m[1]
	}
	if m := opensslRE.FindStringSubmatch(out); m != nil {
		lf.LibraryVersion = m[1]
	}
	return lf
}

// certMounts places the throwaway certificate at every absolute path the
// tree names for a certificate, key or chain.
func (t *tree) certMounts() []stack.FileMount {
	seen := map[string]bool{}
	var out []stack.FileMount
	for _, rel := range t.order {
		t.files[rel].cfg.Walk(func(d *Directive) {
			kind := map[string]string{"sslcertificatefile": "cert", "sslcertificatekeyfile": "key",
				"sslcertificatechainfile": "chain", "sslcacertificatefile": "chain"}[strings.ToLower(d.Name)]
			if kind == "" || d.Section || len(d.Args) == 0 || templated(d.Args[0]) || !strings.HasPrefix(d.Args[0], "/") || seen[d.Args[0]] {
				return
			}
			if kind == "cert" {
				// With no key directive beside it, the key is in the same file.
				kind = "certkey"
				siblings := t.files[rel].cfg.Dirs
				if d.Parent != nil {
					siblings = d.Parent.Block
				}
				for _, o := range siblings {
					if o.Is("SSLCertificateKeyFile") {
						kind = "cert"
					}
				}
			}
			seen[d.Args[0]] = true
			out = append(out, stack.FileMount{Container: d.Args[0], Cert: kind})
		})
	}
	return out
}

// vhostPort reads the port of a <VirtualHost addr:port>.
func vhostPort(v *Directive) int {
	if v == nil || len(v.Args) == 0 {
		return 0
	}
	addr := v.Args[0]
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		if n, err := strconv.Atoi(addr[i+1:]); err == nil {
			return n
		}
	}
	return 0
}

func sni(name string) string {
	if name == "" || name == "_" || strings.ContainsAny(name, "*$ ") {
		return "pledge-throwaway.test"
	}
	return name
}

// Commands of SSLOpenSSLConfCmd that are safe to carry into a minimal
// server: they shape the handshake and name no file.
var carriedCmds = map[string]bool{"curves": true, "groups": true, "ecdhparameters": true, "protocol": true, "minprotocol": true,
	"maxprotocol": true, "options": true, "cipherstring": true, "ciphersuites": true, "signaturealgorithms": true}

func siblings(r ref) []*Directive {
	if r.d.Parent != nil {
		return r.d.Parent.Block
	}
	return r.f.cfg.Dirs
}

// effectiveText renders the TLS directives that apply to the endpoint, for
// the extract rig. rendered replaces the group list when it is defined
// outside the file.
func (t *tree) effectiveText(s *site, rendered string) string {
	sc := scope{s.f, vhostOf0(s.d)}
	if len(s.scopes) > 0 {
		sc = s.scopes[0]
	}
	var sb strings.Builder
	raw := func(r ref, d *Directive) {
		sb.WriteString("    " + strings.TrimSpace(string(r.f.cfg.Data[d.Start:d.End])) + "\n")
	}
	for _, name := range []string{"SSLProtocol", "SSLCipherSuite", "SSLHonorCipherOrder"} {
		r, ok := t.effective(sc.f, sc.vhost, func(d *Directive) bool { return !d.Section && d.Is(name) }, map[string]bool{})
		if !ok {
			continue
		}
		// SSLCipherSuite may appear once per protocol family: carry them all.
		for _, d := range siblings(r) {
			if s.d != nil && Exclusive(d, s.d) {
				continue // another arm of the template conditional
			}
			if !d.Section && d.Is(name) && !d.Templated() {
				raw(r, d)
			}
		}
	}
	if s.d != nil {
		for _, d := range siblings(ref{s.f, s.d}) {
			if d.Section || !d.Is("SSLOpenSSLConfCmd") || len(d.Args) < 2 || !carriedCmds[strings.ToLower(d.Args[0])] {
				continue
			}
			if Exclusive(d, s.d) {
				continue // another arm of the template conditional
			}
			if d == s.d && rendered != "" {
				sb.WriteString("    SSLOpenSSLConfCmd " + d.Args[0] + " " + rendered + "\n")
			} else if !d.Templated() {
				raw(ref{s.f, d}, d)
			}
		}
	}
	return sb.String()
}

// wrapper is a minimal httpd for the stock image. server goes into the
// server configuration, vhost into the one TLS virtual host.
func wrapper(server, vhost string) []byte {
	return []byte(`# Generated by Pledge for testing only. Never written to the repository.
ServerRoot "/usr/local/apache2"
PidFile /tmp/pledge-httpd.pid
Listen 443
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule log_config_module modules/mod_log_config.so
LoadModule headers_module modules/mod_headers.so
LoadModule setenvif_module modules/mod_setenvif.so
LoadModule alias_module modules/mod_alias.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
LoadModule ssl_module modules/mod_ssl.so
User www-data
Group www-data
ServerName pledge-throwaway.test
ErrorLog /proc/self/fd/2
` + server + `<VirtualHost *:443>
    ServerName pledge-throwaway.test
    SSLEngine on
    SSLCertificateFile /pledge/cert.pem
    SSLCertificateKeyFile /pledge/key.pem
` + vhost + `    Redirect 204 /
</VirtualHost>
`)
}

// isSnippet reports whether a file is a flat list of TLS settings that can
// be included in a server configuration.
func isSnippet(f *file) bool {
	ok := true
	f.cfg.Walk(func(d *Directive) {
		switch strings.ToLower(d.Name) {
		case "virtualhost", "listen", "loadmodule", "serverroot", "documentroot", "sslengine",
			"sslcertificatefile", "sslcertificatekeyfile", "include", "includeoptional":
			ok = false
		}
	})
	return ok
}

// Rig implements stack.Rigger. It returns rigs in order of fidelity; the
// pipeline uses the first one that starts on the unchanged working copy.
//
//	build     the repository's own image, started as shipped
//	fragment  a minimal server that includes the file holding the setting
//	extract   a minimal server carrying the effective TLS directives
//
// There is no "full" rig: a repository's httpd tree depends on the layout of
// the distribution it is installed into (ServerRoot, module paths, envvars),
// which a stock image does not reproduce.
func (Stack) Rig(r *repo.Repo, ep finding.Endpoint) ([]*stack.Rig, error) {
	t, s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	base := stack.Rig{VersionCmd: versionCmd, ParseVersion: parseVersion}
	stock := DefaultImage
	if img := ep.Attrs["test_image"]; img != "" {
		// The customer (or a test) names the image this config runs on.
		stock = img
	}
	if s.df != nil {
		if st, ok := s.df.Final(); ok {
			if f, ok := image.Lookup(st.Image); ok && f.Stack == "apache" {
				stock = st.Image
			}
		}
	}
	rendered := ep.Attrs["rendered_groups"]
	if s.ep.Templated && rendered == "" {
		return nil, &stack.ErrNoRig{Reason: "the group list comes from a template variable that has not been traced"}
	}
	var rigs []*stack.Rig

	// build: the repository ships its own image and it serves TLS.
	if s.df != nil && !s.ep.Templated && len(s.scopes) > 0 {
		sc := s.scopes[0]
		port := vhostPort(sc.vhost)
		if port == 0 {
			port = 443
		}
		rig := base
		rig.Build = &stack.Build{ContextRel: path.Dir(s.df.Path), DockerfileRel: s.df.Path}
		rig.Files = t.certMounts()
		rig.Port, rig.ServerName = port, sni(serverName(sc.vhost))
		rig.ConfigTest = []string{"sh", "-c", "if command -v apache2ctl >/dev/null 2>&1; then apache2ctl -t; else httpd -t; fi"}
		rig.Notes = []string{"build: tested the repository's own image, built from " + s.df.Path + "."}
		rigs = append(rigs, &rig)
	}

	mk := func(server, vhost, note string) *stack.Rig {
		rig := base
		rig.Image = stock
		rig.Files = []stack.FileMount{
			{Container: probeConf, Content: wrapper(server, vhost)},
			{Container: "/pledge/cert.pem", Cert: "cert"},
			{Container: "/pledge/key.pem", Cert: "key"},
		}
		rig.Cmd = []string{"httpd", "-f", probeConf, "-DFOREGROUND"}
		rig.ConfigTest = []string{"httpd", "-t", "-f", probeConf}
		rig.Port, rig.ServerName, rig.HealthPath = 443, "pledge-throwaway.test", "/"
		rig.Notes = []string{note}
		return &rig
	}

	// fragment: the setting lives in a snippet meant for the server configuration.
	if s.kind == kindServer && isSnippet(s.f) && !s.f.template && !s.ep.Templated {
		rig := mk("Include /pledge/snippet/"+path.Base(s.f.rel)+"\n", "",
			"fragment: tested "+s.f.rel+" included in a minimal server on "+stock+"; the rest of the site was not started.")
		rig.Dirs = []stack.DirMount{{RepoRel: path.Dir(s.f.rel), Container: "/pledge/snippet"}}
		rigs = append(rigs, rig)
	}

	// extract: always possible.
	rigs = append(rigs, mk("", t.effectiveText(s, rendered),
		"extract: tested the TLS directives that apply to this endpoint in a minimal server on "+stock+"; the rest of the site was not started."))
	return rigs, nil
}
