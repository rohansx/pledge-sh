package gosvc

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// DefaultImage compiles and runs services that name no toolchain of their
// own. Verified here: golang:1.24 is go1.24.13.
const DefaultImage = "golang:1.24"

// Endpoint.Attrs keys a customer (or a test) can set to tell Pledge how to
// start a Go service unattended. Certificate paths are program-specific, so
// without one of the three pairs the real binary is only started when the
// source shows where it reads them.
const (
	AttrCertFile   = "cert_file"   // container path the program reads its certificate from
	AttrKeyFile    = "key_file"    // container path the program reads its key from
	AttrCertEnv    = "cert_env"    // environment variable that names the certificate path
	AttrKeyEnv     = "key_env"     // environment variable that names the key path
	AttrCertFlag   = "cert_flag"   // command-line flag that names the certificate path, without dashes
	AttrKeyFlag    = "key_flag"    // command-line flag that names the key path, without dashes
	AttrPort       = "port"        // TLS port the service listens on
	AttrServerName = "server_name" // SNI to send
	AttrArgs       = "args"        // extra command-line arguments, space separated
	AttrHealthPath = "health_path" // HTTPS path that must answer below 500
	AttrTestImage  = "test_image"  // golang image to compile with
)

var goVersionRE = regexp.MustCompile(`go(\d+\.\d+(?:\.\d+)?)`)

func parseVersion(out string) stack.LiveFacts {
	var lf stack.LiveFacts
	if m := goVersionRE.FindStringSubmatch(out); m != nil {
		lf.LibraryVersion, lf.StackVersion = m[1], m[1]
	}
	return lf
}

func majMin(v string) string {
	a, b := major(v)
	if a == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d", a, b)
}

// buildImage picks the golang image that stands in for the customer's toolchain.
func buildImage(s *site, attrs map[string]string) string {
	if img := attrs[AttrTestImage]; img != "" {
		return img
	}
	if s.hasStage {
		if f, ok := image.Lookup(s.stage.Image); ok && f.LibraryVersion != "" {
			return s.stage.Image
		}
	}
	if s.mod != nil {
		if v := majMin(s.mod.toolchain); v != "" {
			return "golang:" + v
		}
		if ok, known := finding.LibrarySupportsHybrid("Go", s.mod.goVer); known && ok {
			return "golang:" + majMin(s.mod.goVer)
		}
	}
	return DefaultImage
}

type start struct {
	files []stack.FileMount
	env   map[string]string
	args  []string
	port  int
	why   string // why the real binary cannot be started, when it cannot
}

func parsePort(addr string) int {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		addr = addr[i+1:]
	}
	switch addr {
	case "https":
		return 443
	case "http":
		return 80
	}
	n, _ := strconv.Atoi(addr)
	return n
}

// startPlan works out certificates, arguments and port for the real binary.
func startPlan(s *site, attrs map[string]string, df *image.Dockerfile) start {
	st := start{env: map[string]string{}}
	const cert, key = "/pledge/cert.pem", "/pledge/key.pem"
	mount := func(c, k string) {
		st.files = append(st.files, stack.FileMount{Container: c, Cert: "cert"}, stack.FileMount{Container: k, Cert: "key", Mode: 0o644})
	}
	switch {
	case attrs[AttrCertFile] != "" && attrs[AttrKeyFile] != "":
		mount(attrs[AttrCertFile], attrs[AttrKeyFile])
	case attrs[AttrCertEnv] != "" && attrs[AttrKeyEnv] != "":
		mount(cert, key)
		st.env[attrs[AttrCertEnv]], st.env[attrs[AttrKeyEnv]] = cert, key
	case attrs[AttrCertFlag] != "" && attrs[AttrKeyFlag] != "":
		mount(cert, key)
		st.args = append(st.args, "-"+attrs[AttrCertFlag]+"="+cert, "-"+attrs[AttrKeyFlag]+"="+key)
	case s.gf != nil && s.gf.selfCerts:
		// The program supplies its own certificate.
	case s.gf != nil && strings.HasPrefix(s.gf.certLit, "/") && strings.HasPrefix(s.gf.keyLit, "/"):
		mount(s.gf.certLit, s.gf.keyLit)
	default:
		st.why = "the certificate and key paths come from the program's own configuration; set the cert_file/key_file, cert_env/key_env or cert_flag/key_flag attributes to start the real binary"
	}
	st.args = append(st.args, strings.Fields(attrs[AttrArgs])...)
	st.port, _ = strconv.Atoi(attrs[AttrPort])
	if st.port == 0 && s.gf != nil {
		st.port = parsePort(s.gf.addr)
	}
	if st.port == 0 && df != nil {
		if m := regexp.MustCompile(`(?im)^\s*EXPOSE\s+(\d+)`).FindSubmatch(df.Data); m != nil {
			st.port, _ = strconv.Atoi(string(m[1]))
		}
	}
	if st.port == 0 && st.why == "" {
		st.why = "the listen address is not a literal in the source; set the port attribute to start the real binary"
	}
	return st
}

func extractProgram(s *site, goLine string) (mainGo, goMod, envGodebug string) {
	var sb strings.Builder
	var mod strings.Builder
	fmt.Fprintf(&mod, "module pledge.test/extract\n\ngo %s\n", goLine)
	var env []string
	for _, g := range s.settings {
		switch g.where {
		case "go:debug":
			fmt.Fprintf(&sb, "//go:debug %s\n", g)
		case "go.mod":
			fmt.Fprintf(&mod, "\ngodebug %s\n", g)
		default:
			env = append(env, g.String())
		}
	}
	sb.WriteString("// Generated by Pledge for testing only. Never written to the repository.\npackage main\n\n")
	sb.WriteString("import (\n\t\"crypto/tls\"\n\t\"log\"\n\t\"net/http\"\n)\n\nfunc main() {\n\tcfg := &tls.Config{}\n")
	if c := s.cfg; c != nil {
		if c.curves != nil {
			ids := make([]string, len(c.curves.ids))
			for i, id := range c.curves.ids {
				ids[i] = fmt.Sprintf("tls.CurveID(%d)", id)
			}
			fmt.Fprintf(&sb, "\tcfg.CurvePreferences = []tls.CurveID{%s}\n", strings.Join(ids, ", "))
		}
		if c.minV != nil && c.minV.literal {
			fmt.Fprintf(&sb, "\tcfg.MinVersion = 0x%04x\n", c.minV.version)
		}
		if c.maxV != nil && c.maxV.literal {
			fmt.Fprintf(&sb, "\tcfg.MaxVersion = 0x%04x\n", c.maxV.version)
		}
	}
	sb.WriteString("\tsrv := &http.Server{Addr: \":8443\", TLSConfig: cfg, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\tw.Write([]byte(\"ok\\n\"))\n\t})}\n")
	sb.WriteString("\tlog.Fatal(srv.ListenAndServeTLS(\"/pledge/cert.pem\", \"/pledge/key.pem\"))\n}\n")
	return sb.String(), mod.String(), strings.Join(env, ",")
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Rig implements stack.Rigger. Rigs in order of fidelity:
//
//	build    the repository's own Dockerfile, started as shipped
//	full     the repository's own main package, compiled offline in a golang
//	         image and started (standard-library-only or vendored modules)
//	extract  a generated Go TLS server whose tls.Config carries exactly the
//	         CurvePreferences, MinVersion and MaxVersion found in the source,
//	         plus the GODEBUG settings that apply
//
// Outbound client configurations get no rig: the harness judges servers.
func (Stack) Rig(r *repo.Repo, ep finding.Endpoint) ([]*stack.Rig, error) {
	t := scan(r)
	var s *site
	if ep.Attrs["godebug_where"] != "" {
		// The setting itself disappears once fixed; test the server it governs.
		if ep.Direction == finding.Inbound {
			s = t.serverUnder(t.scope(ep.File, ep.Attrs["godebug_where"]))
		}
		if s == nil {
			return nil, &stack.ErrNoRig{Reason: "this GODEBUG setting affects outbound connections only (no TLS listener was found in the code it applies to). The handshake harness tests servers, so the effect on a client cannot be verified here."}
		}
	} else {
		for _, o := range t.sites {
			if o.ep.ID == ep.ID {
				s = o
			}
		}
		if s == nil {
			return nil, fmt.Errorf("go: endpoint %s no longer exists in the working copy", ep.ID)
		}
	}
	if s.ep.Direction == finding.Outbound {
		return nil, &stack.ErrNoRig{Reason: "this is an outbound client configuration. The handshake harness tests servers; verifying a client needs a peer that records what the client offers, which is not built yet."}
	}
	if s.cfg != nil && s.cfg.curves != nil && !s.cfg.curves.literal {
		return nil, &stack.ErrNoRig{Reason: fmt.Sprintf("CurvePreferences is set from `%s`, which is not a literal list in %s.", oneLine(s.cfg.curves.raw), s.ep.File)}
	}
	img := buildImage(s, ep.Attrs)
	base := stack.Rig{VersionCmd: []string{"go", "version"}, ParseVersion: parseVersion,
		ServerName: "pledge-throwaway.test", HealthPath: ep.Attrs[AttrHealthPath]}
	if n := ep.Attrs[AttrServerName]; n != "" {
		base.ServerName = n
	}
	var rigs []*stack.Rig
	var notStarted []string

	// build: the repository's own image.
	if s.df != nil {
		if plan := startPlan(s, ep.Attrs, s.df); plan.why == "" {
			rig := base
			rig.VersionCmd, rig.ParseVersion = nil, nil // the final image usually has no go tool
			rig.Build = &stack.Build{ContextRel: path.Dir(s.df.Path), DockerfileRel: s.df.Path}
			rig.Files, rig.Env, rig.Cmd, rig.Port = plan.files, plan.env, plan.args, plan.port
			rig.Notes = []string{"build: built the repository's own image from " + s.df.Path + " and started it with a throwaway certificate."}
			rigs = append(rigs, &rig)
		} else {
			notStarted = append(notStarted, "the image from "+s.df.Path+" was not started: "+plan.why)
		}
	}

	// full: compile the repository's own main package without network.
	switch {
	case s.gf == nil || s.gf.pkg != "main" || !s.gf.listens:
		notStarted = append(notStarted, "the file is not a main package that starts a listener")
	case s.mod == nil:
		notStarted = append(notStarted, "there is no go.mod, so the package cannot be compiled as it stands")
	default:
		flags := "-mod=mod"
		if _, err := os.Stat(filepath.Join(r.Root, filepath.FromSlash(s.mod.dir), "vendor", "modules.txt")); err == nil {
			flags = "-mod=vendor"
		} else if s.mod.requires {
			notStarted = append(notStarted, "the module has dependencies that are not vendored, and test containers have no network to fetch them")
			break
		}
		plan := startPlan(s, ep.Attrs, nil)
		if plan.why != "" {
			notStarted = append(notStarted, plan.why)
			break
		}
		pkg := strings.TrimPrefix(strings.TrimPrefix(path.Dir(s.gf.rel), s.mod.dir), "/")
		if pkg == "" {
			pkg = "."
		}
		args := ""
		for _, a := range plan.args {
			args += " " + shQuote(a)
		}
		rig := base
		rig.Image = img
		rig.Dirs = []stack.DirMount{{RepoRel: s.mod.dir, Container: "/pledge/mod"}}
		rig.Files, rig.Port = plan.files, plan.port
		rig.Env = map[string]string{"GOFLAGS": flags, "GOPROXY": "off", "GOTOOLCHAIN": "local"}
		for k, v := range plan.env {
			rig.Env[k] = v
		}
		_, _, envDebug := extractProgram(s, "1.24")
		if envDebug != "" {
			rig.Env["GODEBUG"] = envDebug
		}
		rig.Entrypoint = "sh"
		rig.Cmd = []string{"-c", "cp -r /pledge/mod /tmp/pledge-build && cd /tmp/pledge-build/" + shQuote(pkg) +
			" && go build -o /tmp/pledge-svc . && exec /tmp/pledge-svc" + args}
		rig.Notes = []string{fmt.Sprintf("full: compiled the repository's own package %s with %s, without network, and started the real binary.", path.Dir(s.gf.rel), img)}
		rigs = append(rigs, &rig)
	}

	// extract: always possible for a server.
	goLine := majMin(img[strings.LastIndex(img, ":")+1:])
	if s.mod != nil && s.mod.goVer != "" {
		// Keep the module's go line: it selects GODEBUG defaults. It cannot
		// exceed the toolchain that compiles the test server.
		ma, mb := major(s.mod.goVer)
		ia, ib := major(goLine)
		if goLine == "" || ma < ia || (ma == ia && mb <= ib) {
			goLine = s.mod.goVer
		}
	}
	if goLine == "" {
		goLine = "1.24"
	}
	mainGo, goMod, envDebug := extractProgram(s, goLine)
	rig := base
	rig.Image = img
	rig.Files = []stack.FileMount{
		{Container: "/pledge/src/main.go", Content: []byte(mainGo)},
		{Container: "/pledge/src/go.mod", Content: []byte(goMod)},
		{Container: "/pledge/cert.pem", Cert: "cert"},
		{Container: "/pledge/key.pem", Cert: "key", Mode: 0o644},
	}
	rig.Env = map[string]string{"GOFLAGS": "-mod=mod", "GOPROXY": "off", "GOTOOLCHAIN": "local"}
	if envDebug != "" {
		rig.Env["GODEBUG"] = envDebug
	}
	rig.Entrypoint = "sh"
	rig.Cmd = []string{"-c", "cp -r /pledge/src /tmp/pledge-build && cd /tmp/pledge-build && go build -o /tmp/pledge-server . && exec /tmp/pledge-server"}
	rig.Port, rig.HealthPath, rig.ServerName = 8443, "/", "pledge-throwaway.test"
	what := "the library defaults this listener relies on"
	if s.cfg != nil {
		what = "exactly the CurvePreferences, MinVersion and MaxVersion found at " + s.ep.File + ":" + strconv.Itoa(s.cfg.line)
	}
	note := fmt.Sprintf("extract: compiled a generated Go TLS server with %s (go.mod `go %s`) whose tls.Config carries %s", img, goLine, what)
	if len(s.settings) > 0 {
		var gs []string
		for _, g := range s.settings {
			gs = append(gs, g.String()+" ("+g.where+")")
		}
		note += ", with GODEBUG " + strings.Join(gs, ", ")
	}
	note += ". The service itself was not started"
	if len(notStarted) > 0 {
		note += ": " + strings.Join(notStarted, "; ")
	}
	rig.Notes = []string{note + "."}
	if s.mod == nil || s.mod.toolchain == "" && !s.hasStage {
		rig.Notes = append(rig.Notes, "The repository does not say which Go toolchain builds this service; "+img+" was used.")
	}
	rigs = append(rigs, &rig)
	return rigs, nil
}
