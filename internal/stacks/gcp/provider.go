package gcp

// The hashicorp/google provider version a module pins.
//
// post_quantum_key_exchange exists in the provider from TFProviderWithPQ
// on. Measured on 5 December 2026 with Terraform 1.14: terraform validate
// rejects the argument on google_compute_ssl_policy and
// google_compute_region_ssl_policy with provider 7.33.0 ("An argument named
// "post_quantum_key_exchange" is not expected here") and accepts it with
// 7.34.0. A module that pins an older provider would fail to plan after the
// edit, so before adding the argument the recipe reads the module's pin.

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/repo"
)

// providerPin is what a module says about its hashicorp/google provider.
type providerPin struct {
	constraint string // as written, "" when none was found
	file       string
	line       int
	locked     string // version in .terraform.lock.hcl, "" when none
	lockFile   string
}

var (
	googleBlockRE = regexp.MustCompile(`(?s)\bgoogle\s*=\s*\{([^{}]*)\}`)
	versionAttrRE = regexp.MustCompile(`\bversion\s*=\s*"([^"]*)"`)
	sourceAttrRE  = regexp.MustCompile(`\bsource\s*=\s*"([^"]*)"`)
	lockGoogleRE  = regexp.MustCompile(`(?s)provider\s+"registry\.terraform\.io/hashicorp/google"\s*\{[^}]*?\bversion\s*=\s*"([^"]+)"`)
)

// readPin reads the pin of the module (directory) that holds rel. Only the
// module's own files count: a child module's required_providers states
// what it accepts, and the root that calls it chooses within that.
func readPin(r *repo.Repo, rel string) providerPin {
	dir := path.Dir(rel)
	var p providerPin
	for _, f := range r.Files() {
		if path.Dir(f) != dir {
			continue
		}
		data, err := r.Read(f)
		if err != nil {
			continue
		}
		text := string(data)
		switch {
		case strings.HasSuffix(f, ".tf") && p.constraint == "" && strings.Contains(text, "required_providers"):
			for _, m := range googleBlockRE.FindAllStringSubmatchIndex(text, -1) {
				body := text[m[2]:m[3]]
				if s := sourceAttrRE.FindStringSubmatch(body); s != nil && s[1] != "hashicorp/google" && s[1] != "registry.terraform.io/hashicorp/google" {
					continue
				}
				v := versionAttrRE.FindStringSubmatchIndex(body)
				if v == nil {
					continue
				}
				p.constraint, p.file = body[v[2]:v[3]], f
				p.line = 1 + strings.Count(text[:m[2]+v[0]], "\n")
				break
			}
		case path.Base(f) == ".terraform.lock.hcl":
			if m := lockGoogleRE.FindStringSubmatch(text); m != nil {
				p.locked, p.lockFile = m[1], f
			}
		}
	}
	return p
}

type semver [3]int

func parseVersion(s string) (semver, int, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return semver{}, 0, false
	}
	var v semver
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return semver{}, 0, false
		}
		v[i] = n
	}
	return v, len(parts), true
}

func (a semver) cmp(b semver) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func (a semver) String() string { return fmt.Sprintf("%d.%d.%d", a[0], a[1], a[2]) }

type clause struct {
	op string
	v  semver
	n  int // parts written
}

func (c clause) holds(x semver) bool {
	d := x.cmp(c.v)
	switch c.op {
	case "=", "":
		return d == 0
	case "!=":
		return d != 0
	case ">":
		return d > 0
	case ">=":
		return d >= 0
	case "<":
		return d < 0
	case "<=":
		return d <= 0
	case "~>":
		// ~> 4.47.0 allows 4.47.x; ~> 4.47 and ~> 4 allow 4.x.
		if d < 0 {
			return false
		}
		if c.n == 3 {
			return x[0] == c.v[0] && x[1] == c.v[1]
		}
		return x[0] == c.v[0]
	}
	return false
}

var clauseRE = regexp.MustCompile(`^(~>|>=|<=|!=|>|<|=)?\s*(\S+)$`)

// admits reports whether some version at or above min satisfies a
// Terraform version constraint. ok is false when the constraint cannot be
// read.
func admits(constraint, min string) (yes, ok bool) {
	lo, _, ok := parseVersion(min)
	if !ok {
		return false, false
	}
	var cs []clause
	for _, part := range strings.Split(constraint, ",") {
		m := clauseRE.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			return false, false
		}
		v, n, ok := parseVersion(m[2])
		if !ok {
			return false, false
		}
		cs = append(cs, clause{m[1], v, n})
	}
	// The least satisfying version at or above min, if any, is min itself,
	// a version a clause names, or the one just after it.
	cands := []semver{lo}
	for _, c := range cs {
		cands = append(cands, c.v, semver{c.v[0], c.v[1], c.v[2] + 1})
	}
	for _, x := range cands {
		if x.cmp(lo) < 0 {
			continue
		}
		all := true
		for _, c := range cs {
			all = all && c.holds(x)
		}
		if all {
			return true, true
		}
	}
	return false, true
}

// callerPin is the pin of a module that calls the policy's module, directly
// or through others.
type callerPin struct {
	providerPin
	call string // file:line of the module block that leads here
}

var moduleSourceRE = regexp.MustCompile(`(?s)\bmodule\s+"[^"]*"\s*\{[^{}]*?\bsource\s*=\s*"(\.{1,2}/[^"]*)"`)

// callerPins reads the pins of every module in the repository that calls
// the module holding rel through a local source ("../sdv-ssl-policy"),
// and of their callers in turn. Terraform plans a child module with the one
// provider version the whole configuration agrees on, so a caller that pins
// below TFProviderWithPQ holds the child back as well.
func callerPins(r *repo.Repo, rel string) []callerPin {
	var tfs []string
	for _, f := range r.Files() {
		if strings.HasSuffix(f, ".tf") {
			tfs = append(tfs, f)
		}
	}
	var out []callerPin
	seen := map[string]bool{path.Dir(rel): true}
	queue := []string{path.Dir(rel)}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		for _, f := range tfs {
			data, err := r.Read(f)
			if err != nil || !strings.Contains(string(data), "module") {
				continue
			}
			text := string(data)
			for _, m := range moduleSourceRE.FindAllStringSubmatchIndex(text, -1) {
				if path.Clean(path.Join(path.Dir(f), text[m[2]:m[3]])) != dir {
					continue
				}
				cd := path.Dir(f)
				if seen[cd] {
					continue
				}
				seen[cd] = true
				queue = append(queue, cd)
				out = append(out, callerPin{providerPin: readPin(r, f), call: fmt.Sprintf("%s:%d", f, 1+strings.Count(text[:m[2]], "\n"))})
			}
		}
	}
	return out
}
