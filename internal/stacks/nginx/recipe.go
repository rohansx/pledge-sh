package nginx

import (
	"fmt"
	"path"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "nginx-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// LogFormatName is the log format the recipe adds for observability.
const LogFormatName = "pledge_kx"

type editor struct {
	r     *repo.Repo
	files map[string]bool
	steps []string
}

// apply re-parses a file and runs one structured edit against it.
func (e *editor) apply(rel string, edit func(cfg *Config) ([]byte, string)) error {
	data, err := e.r.Read(rel)
	if err != nil {
		return err
	}
	cfg, err := Parse(data)
	if err != nil {
		return err
	}
	out, step := edit(cfg)
	if out == nil || string(out) == string(data) {
		return nil
	}
	if _, err := Parse(out); err != nil {
		return fmt.Errorf("nginx: edit to %s produced invalid configuration: %w", rel, err)
	}
	if err := e.r.Write(rel, out); err != nil {
		return err
	}
	e.files[rel] = true
	e.steps = append(e.steps, step)
	return nil
}

// Fix implements stack.Fixer.
//
// Preconditions: the linked OpenSSL is 3.5 or newer (read live from the
// baseline container when available). Prerequisite: otherwise move the base
// image to a release that ships OpenSSL 3.5. The edit: set ssl_ecdh_curve to
// the profile's groups with one preference tier per hybrid, and make sure
// TLS 1.3 is enabled. Observability: define a log format with $ssl_curve.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	_, s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if s.ep.Templated {
		return nil, &stack.Unresolved{File: s.ep.File, Line: s.ep.Line, Expr: s.ep.GroupsRaw,
			Reason: "the group list comes from a template variable"}
	}
	ed := &editor{r: r, files: map[string]bool{}}
	ch := &stack.Change{}
	groups := stack.OpenSSLGroups(kx)

	// Prerequisite: a library with ML-KEM.
	libVersion, libSource := s.ep.LibraryVersion, "the base image"
	if fc.Live.LibraryVersion != "" {
		libVersion, libSource = fc.Live.LibraryVersion, "the running container"
	}
	if supports, known := finding.LibrarySupportsHybrid("OpenSSL", libVersion); known && !supports {
		if s.df == nil {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("nginx is linked against OpenSSL %s (read from %s), which has no ML-KEM, and this repository has no Dockerfile that controls the image.", libVersion, libSource)}
		}
		st, _ := s.df.Final()
		next, ok := image.Upgrade(st.Image)
		if !ok {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("nginx is linked against OpenSSL %s, which has no ML-KEM, and no mechanical upgrade is known for base image %s.", libVersion, st.Image),
				Tried: []string{"looked for a newer tag of " + st.Image + " that ships OpenSSL 3.5"}}
		}
		if err := r.Write(s.df.Path, s.df.SetImage(st, next)); err != nil {
			return nil, err
		}
		ed.files[s.df.Path] = true
		ed.steps = append(ed.steps, fmt.Sprintf("Moved the base image in `%s` from `%s` to `%s`, because OpenSSL %s has no ML-KEM.", s.df.Path, st.Image, next, libVersion))
		ch.Notes = append(ch.Notes, fmt.Sprintf("The base image changes from %s to %s. Review any packages your image installs on top of it.", st.Image, next))
	}

	// The edit: the group list.
	if s.curve != nil {
		idx := ordinal(s.f.cfg, s.curve)
		err = ed.apply(s.f.rel, func(cfg *Config) ([]byte, string) {
			ds := cfg.Find("ssl_ecdh_curve")
			if idx < 0 || idx >= len(ds) {
				return nil, ""
			}
			return ReplaceArgs(cfg.Data, ds[idx], groups),
				fmt.Sprintf("Set `ssl_ecdh_curve %s;` in `%s` (was `%s`).", groups, s.f.rel, s.ep.GroupsRaw)
		})
	} else {
		err = ed.apply(s.f.rel, func(cfg *Config) ([]byte, string) {
			data := cfg.Data
			line := "ssl_ecdh_curve " + groups + ";"
			// One line in the http block covers every server in the file.
			if https := cfg.Find("http"); len(https) == 1 && https[0].HasBlock {
				return InsertInBlock(data, https[0], line), fmt.Sprintf("Added `%s` to the http block of `%s`.", line, s.f.rel)
			}
			// Otherwise each TLS server gets the line; edit bottom-up so offsets stay valid.
			var servers []*Directive
			cfg.Walk(func(d *Directive) {
				if isTLSServer(nil, nil, d) {
					has := false
					for _, c := range d.Block {
						if c.Name == "ssl_ecdh_curve" {
							has = true
						}
					}
					if !has {
						servers = append(servers, d)
					}
				}
			})
			for i := len(servers) - 1; i >= 0; i-- {
				anchor := servers[i].Block[0]
				for _, c := range servers[i].Block {
					if strings.HasPrefix(c.Name, "ssl_") || c.Name == "listen" {
						anchor = c
					}
				}
				data = InsertAfter(data, anchor, line)
			}
			return data, fmt.Sprintf("Added `%s` to %d TLS server block(s) in `%s`.", line, len(servers), s.f.rel)
		})
	}
	if err != nil {
		return nil, err
	}

	// TLS versions: the hybrid exists only in TLS 1.3.
	if s.hasProt && !s.proto.d.Templated() {
		want := append([]string{}, s.proto.d.Args...)
		has13 := false
		for _, a := range want {
			if a == "TLSv1.3" {
				has13 = true
			}
		}
		if !has13 {
			want = append(want, "TLSv1.3")
		}
		if kx.TLS12 == "disable" {
			want = []string{"TLSv1.3"}
		}
		if strings.Join(want, " ") != strings.Join(s.proto.d.Args, " ") {
			idx := ordinal(s.proto.f.cfg, s.proto.d)
			old := strings.Join(s.proto.d.Args, " ")
			err = ed.apply(s.proto.f.rel, func(cfg *Config) ([]byte, string) {
				ds := cfg.Find("ssl_protocols")
				if idx < 0 || idx >= len(ds) {
					return nil, ""
				}
				return ReplaceArgs(cfg.Data, ds[idx], strings.Join(want, " ")),
					fmt.Sprintf("Set `ssl_protocols %s;` in `%s` (was `%s`).", strings.Join(want, " "), s.proto.f.rel, old)
			})
			if err != nil {
				return nil, err
			}
		}
	} else if kx.TLS12 == "disable" && !s.hasProt {
		err = ed.apply(s.f.rel, func(cfg *Config) ([]byte, string) {
			ds := cfg.Find("ssl_ecdh_curve")
			if len(ds) == 0 {
				return nil, ""
			}
			data := cfg.Data
			for i := len(ds) - 1; i >= 0; i-- {
				data = InsertBefore(data, ds[i], "ssl_protocols TLSv1.3;")
			}
			return data, fmt.Sprintf("Added `ssl_protocols TLSv1.3;` in `%s`.", s.f.rel)
		})
		if err != nil {
			return nil, err
		}
	}

	// Observability: let the customer measure which clients still connect
	// classically. Only a log format is added; existing access logs are not
	// redirected or reformatted.
	if kx.LogGroup {
		if note := addLogFormat(ed, r, s); note != "" {
			ch.Notes = append(ch.Notes, note)
		}
	}

	if len(ed.files) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	for f := range ed.files {
		ch.Files = append(ch.Files, f)
	}
	ch.Steps = ed.steps
	ch.Summary = fmt.Sprintf("Sets nginx key exchange to %s under the %s profile.", groups, kx.Profile)
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	return ch, nil
}

func addLogFormat(ed *editor, r *repo.Repo, s *site) string {
	t, _ := scan(r)
	for _, rel := range t.order {
		for _, d := range t.files[rel].cfg.Find("log_format") {
			if strings.Contains(strings.Join(d.Args, " "), "$ssl_curve") {
				return ""
			}
		}
	}
	target := ""
	for _, cand := range []string{s.f.rel, path.Join(s.f.root, "nginx.conf")} {
		if f, ok := t.files[cand]; ok && len(f.cfg.Find("http")) == 1 {
			target = cand
			break
		}
	}
	how := fmt.Sprintf("To measure real traffic, add `access_log /var/log/nginx/kx.log %s;` where you want it.", LogFormatName)
	if target == "" {
		return "No http block is defined in this repository, so no log format was added. To measure which clients still connect classically, log `$ssl_curve`."
	}
	line := "log_format " + LogFormatName + " '$remote_addr $ssl_protocol $ssl_curve';"
	if err := ed.apply(target, func(cfg *Config) ([]byte, string) {
		return InsertInBlock(cfg.Data, cfg.Find("http")[0], line),
			fmt.Sprintf("Defined log format `%s` in `%s`, which records the negotiated group of each connection.", LogFormatName, target)
	}); err != nil {
		return ""
	}
	return how
}

// RenderGroups implements stack.GroupSyntax.
func (Stack) RenderGroups(kx policy.KX) string { return stack.OpenSSLGroups(kx) }

// ParseGroups implements stack.GroupSyntax.
func (Stack) ParseGroups(raw string) ([]string, [][]string) { return stack.ParseOpenSSLGroups(raw) }
