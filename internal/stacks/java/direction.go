package java

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/repo"
)

// jvmEvidence is what a repository shows about the TLS its JVM speaks: where
// it serves TLS, where it opens TLS connections, and whether it replaces the
// JDK's own TLS provider. A JVM-wide setting such as jdk.tls.namedGroups
// governs both sides, so the side it is judged on follows from this.
type jvmEvidence struct {
	server   []string // "what (where)", e.g. "server.ssl in application.yml"
	client   []string
	provider string // a JSSE provider installed ahead of the JDK's, if any
}

// Identifiers that mean the code serves TLS itself.
var serverIdents = map[string]bool{
	"SSLServerSocket": true, "SSLServerSocketFactory": true, "getServerSocketFactory": true,
	"HttpsServer": true, "HttpsConfigurator": true, "forServer": true,
	"setNeedClientAuth": true, "setWantClientAuth": true,
}

// Identifiers that mean the code opens TLS (or HTTPS) connections.
var clientIdents = map[string]bool{
	"HttpsURLConnection": true, "HttpClient": true, "HttpClients": true, "newHttpClient": true,
	"RestTemplate": true, "RestClient": true, "WebClient": true, "OkHttpClient": true,
	"SSLSocketFactory": true, "forClient": true,
}

// clientMode reads SSLSocket/SSLEngine.setUseClientMode(true|false) at i.
func clientMode(t []token, i int) (mode string, ok bool) {
	if i+3 < len(t) && t[i].is(tIdent, "setUseClientMode") && t[i+1].is(tPunct, "(") && t[i+3].is(tPunct, ")") {
		switch t[i+2].text {
		case "true":
			return "client", true
		case "false":
			return "server", true
		}
	}
	return "", false
}

// sourceSides lists the server and client identifiers one source file uses.
func sourceSides(t []token) (server, client []string) {
	seenS, seenC := map[string]bool{}, map[string]bool{}
	for i, tk := range t {
		if tk.kind != tIdent {
			continue
		}
		if mode, ok := clientMode(t, i); ok {
			name := "setUseClientMode(" + t[i+2].text + ")"
			if mode == "server" && !seenS[name] {
				seenS[name] = true
				server = append(server, name)
			} else if mode == "client" && !seenC[name] {
				seenC[name] = true
				client = append(client, name)
			}
			continue
		}
		if serverIdents[tk.text] && !seenS[tk.text] {
			seenS[tk.text] = true
			server = append(server, tk.text)
		}
		if clientIdents[tk.text] && !seenC[tk.text] {
			seenC[tk.text] = true
			client = append(client, tk.text)
		}
	}
	return server, client
}

func isTrue(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(strings.TrimSpace(b), "true")
	}
	return false
}

// springServerSSL reports whether a Spring Boot configuration file turns on
// TLS for the embedded server: a server.ssl block whose enabled key is not
// false. Profiles in one YAML file are read as separate documents.
func springServerSSL(rel string, data []byte) bool {
	base := strings.ToLower(path.Base(rel))
	if !strings.HasPrefix(base, "application") && !strings.HasPrefix(base, "bootstrap") {
		return false
	}
	switch path.Ext(base) {
	case ".properties":
		keys := map[string]string{}
		for _, p := range properties(data) {
			keys[p.key] = p.value
		}
		on := false
		for k := range keys {
			on = on || strings.HasPrefix(k, "server.ssl.")
		}
		if v, ok := keys["server.ssl.enabled"]; ok && !isTrue(v) {
			return false
		}
		return on
	case ".yml", ".yaml":
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); err != nil {
				return false
			}
			srv, _ := doc["server"].(map[string]any)
			ssl, _ := srv["ssl"].(map[string]any)
			if len(ssl) == 0 {
				if v, ok := doc["server.ssl.enabled"]; ok && isTrue(v) {
					return true
				}
				continue
			}
			if v, ok := ssl["enabled"]; ok && !isTrue(v) {
				continue
			}
			return true
		}
	}
	return false
}

// readEvidence scans the repository's non-test sources and Spring Boot
// configuration once.
func readEvidence(r *repo.Repo) jvmEvidence {
	var ev jvmEvidence
	for _, rel := range r.Files() {
		if skipPathRE.MatchString(rel) {
			continue
		}
		base := strings.ToLower(path.Base(rel))
		isSource := strings.HasSuffix(base, ".java") || strings.HasSuffix(base, ".kt")
		isConf := strings.HasPrefix(base, "application") || strings.HasPrefix(base, "bootstrap")
		if !isSource && !isConf {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		if isConf {
			if springServerSSL(rel, data) {
				ev.server = append(ev.server, "server.ssl in "+rel)
			}
			continue
		}
		t := lex(data)
		srv, cli := sourceSides(t)
		for _, s := range srv {
			ev.server = append(ev.server, s+" in "+rel)
		}
		for _, c := range cli {
			ev.client = append(ev.client, c+" in "+rel)
		}
		for _, tk := range t {
			if ev.provider == "" && (tk.is(tIdent, "BouncyCastleJsseProvider") || tk.kind == tString && tk.text == "BCJSSE") {
				ev.provider = fmt.Sprintf("the BouncyCastle JSSE provider (%s line %d)", rel, repo.LineOf(data, tk.start))
			}
		}
	}
	sort.Strings(ev.server)
	sort.Strings(ev.client)
	return ev
}

func firstFew(items []string, n int) string {
	if len(items) > n {
		return strings.Join(items[:n], ", ") + fmt.Sprintf(" and %d more", len(items)-n)
	}
	return strings.Join(items, ", ")
}

// jvmOutbound decides whether a JVM-wide setting also has an outbound
// side to judge: the repository opens TLS connections. It returns the
// reason, or "" when nothing shows the JVM connecting anywhere.
func (ev jvmEvidence) jvmOutbound() string {
	if len(ev.client) == 0 {
		return ""
	}
	if len(ev.server) == 0 {
		return "outbound: the repository opens TLS connections (" + firstFew(ev.client, 3) + ") and nothing in it serves TLS from the JVM (no server.ssl, SSLServerSocket or HttpsServer outside tests); the setting is JVM-wide, so this is the side it acts on"
	}
	return "outbound: the setting is JVM-wide; the repository serves TLS (" + firstFew(ev.server, 2) + ") and also opens TLS connections (" + firstFew(ev.client, 3) + "). This endpoint is the outbound side"
}

// fileDirection decides the side of an SSLParameters.setNamedGroups call
// from the file it is in.
func fileDirection(t []token) (outbound bool, why string) {
	srv, cli := sourceSides(t)
	switch {
	case len(cli) > 0 && len(srv) == 0:
		return true, "outbound: the file opens TLS connections (" + strings.Join(cli, ", ") + ") and serves none"
	case len(cli) > 0:
		return false, "undetermined: the file both serves TLS (" + strings.Join(srv, ", ") + ") and opens TLS connections (" + strings.Join(cli, ", ") + ")"
	}
	return false, ""
}
