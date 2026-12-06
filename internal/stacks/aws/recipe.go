package aws

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "aws-lb-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// RenderGroups implements stack.GroupSyntax. A listener has no group list,
// only a policy name; the engine calls this when the policy comes from an
// expression that has to be traced.
func (Stack) RenderGroups(policy.KX) string { return RecommendedPQ }

// ParseGroups implements stack.GroupSyntax. A policy name is not a group
// list, so nothing a tracer proposes is accepted as one.
func (Stack) ParseGroups(string) ([]string, [][]string) { return nil, nil }

// insertTF adds ssl_policy to a listener block, after the protocol line when
// there is one, aligned with it.
func insertTF(data []byte, b *hclBlock, value string) []byte {
	var anchor *hclAttr
	for _, name := range []string{"protocol", "certificate_arn", "port", "load_balancer_arn"} {
		if anchor = b.attr(name); anchor != nil {
			break
		}
	}
	lineEnd := func(o int) int {
		if i := strings.IndexByte(string(data[o:]), '\n'); i >= 0 {
			return o + i + 1
		}
		return len(data)
	}
	indent, eq, at := "  ", 0, lineEnd(b.BodyStart)
	if anchor != nil {
		ls := strings.LastIndexByte(string(data[:anchor.Start]), '\n') + 1
		indent, eq, at = string(data[ls:anchor.Start]), anchor.EqCol, lineEnd(anchor.ExprEnd)
	}
	name := indent + "ssl_policy"
	for len(name) < eq-1 {
		name += " "
	}
	line := fmt.Sprintf("%s = %q\n", name, value)
	out := append([]byte{}, data[:at]...)
	if at > 0 && data[at-1] != '\n' {
		out = append(out, '\n')
	}
	return append(append(out, line...), data[at:]...)
}

// Fix implements stack.Fixer.
//
// Preconditions: the policy can be traced to text in this repository. The
// edit: replace the policy name with the post-quantum policy of the same
// line (FIPS stays FIPS), or add it where the listener names none.
// Observability: none; the negotiated group appears in the load balancer's
// connection logs, which this repository may or may not enable.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if s.unresolved != "" {
		return nil, &stack.Unresolved{File: s.rel, Line: s.ep.Line, Expr: s.expr, Reason: s.unresolved}
	}
	ch := &stack.Change{}
	files := map[string]bool{}
	var target, old string
	cdkNote := ""

	if s.unset && s.cdk {
		// A CDK listener with no sslPolicy: turn on the feature flag that
		// gives such listeners the post-quantum policy.
		if s.cdkApp == "" {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("listener `%s` in %s names no sslPolicy, and no cdk.json was found to turn on %s. Add `sslPolicy: SslPolicy.TLS13_12_RES_PQ` to the listener, or the flag to the app's cdk.json context.", s.ep.Name, s.rel, cdkPQFlag)}
		}
		if pin, ok := findCDKPin(r.Read, r.Files(), s.rel); ok && versionLess(pin.version, cdkPQSince) {
			if pin.exact {
				return nil, &stack.Blocked{Reason: fmt.Sprintf("`%s` requires aws-cdk-lib %s, and the feature flag %s first exists in aws-cdk-lib %s. Raise the requirement to %s or later; Pledge does not upgrade the library.", pin.file, pin.version, cdkPQFlag, cdkPQSince, cdkPQSince)}
			}
			cdkNote = fmt.Sprintf("`%s` allows aws-cdk-lib from %s; the feature flag only takes effect from %s, so the installed release (see the lock file) must be at least %s.", pin.file, pin.version, cdkPQSince, cdkPQSince)
		}
		data, err := r.Read(s.cdkApp)
		if err != nil {
			return nil, err
		}
		out, err := enableCDKFlag(data)
		if err != nil {
			return nil, fmt.Errorf("aws-lb: %s: %w", s.cdkApp, err)
		}
		if err := r.Write(s.cdkApp, out); err != nil {
			return nil, err
		}
		old, target = DefaultPolicy, cdkFlagPolicy
		files[s.cdkApp] = true
		ch.Steps = append(ch.Steps, fmt.Sprintf("Turn on `%s` in `%s`. CDK then sets `%s` on every HTTPS and TLS listener of the app that names no sslPolicy, `%s` in `%s` among them.", cdkPQFlag, s.cdkApp, cdkFlagPolicy, s.ep.Name, s.rel))
		cdkNote = strings.TrimSpace(cdkNote + " AWS's flag picks the non-restricted policy (" + cdkFlagPolicy + ", AES-CBC kept for TLS 1.2 clients), not the restricted one Pledge writes elsewhere.")
	} else if s.unset {
		old, target = DefaultPolicy, RecommendedPQ
		var out []byte
		if s.tf != nil {
			out = insertTF(s.tfData, s.tf, target)
			if _, err := parseHCL(out); err != nil {
				return nil, fmt.Errorf("aws-lb: edit to %s produced invalid HCL: %w", s.rel, err)
			}
		} else {
			q := byte(0)
			if k, _ := mapGet(s.props, "Protocol"); k != nil {
				_, v := mapGet(s.props, "Protocol")
				q = s.doc.quoteOf(v)
			}
			if out, err = s.doc.addKey(s.props, "SslPolicy", yq(target, q)); err != nil {
				return nil, fmt.Errorf("aws-lb: %s: %w", s.rel, err)
			}
			if _, err := parseYAML(out); err != nil {
				return nil, fmt.Errorf("aws-lb: edit to %s produced an invalid template: %w", s.rel, err)
			}
		}
		if err := r.Write(s.rel, out); err != nil {
			return nil, err
		}
		files[s.rel] = true
		ch.Steps = append(ch.Steps, fmt.Sprintf("Set the security policy of `%s` to `%s` in `%s`. None was set, so `%s` applied.", s.ep.Name, target, s.rel, DefaultPolicy))
	} else {
		// Replace every classical policy the listener can resolve to, last
		// offset first so earlier ranges stay valid.
		lits := append([]lit{}, s.lits...)
		sort.Slice(lits, func(i, j int) bool {
			if lits[i].file != lits[j].file {
				return lits[i].file < lits[j].file
			}
			return lits[i].start > lits[j].start
		})
		for _, l := range lits {
			if IsPQ(l.value) {
				continue
			}
			data, err := r.Read(l.file)
			if err != nil {
				return nil, err
			}
			want := Replacement(l.value)
			text, written := want, l.value
			if l.bare {
				text = fmt.Sprintf("%q", want)
			}
			if l.member != "" {
				m, ok := cdkMembers[want]
				if !ok {
					return nil, &stack.Blocked{Reason: fmt.Sprintf("the CDK SslPolicy enum recorded by Pledge has no member for %s, so `SslPolicy.%s` in %s line %d cannot be replaced; set the policy name another way or upgrade aws-cdk-lib", want, l.member, l.file, l.line)}
				}
				text, written = m, l.member
				if pin, ok := findCDKPin(r.Read, r.Files(), l.file); ok && versionLess(pin.version, cdkPQSince) {
					if pin.exact {
						return nil, &stack.Blocked{Reason: fmt.Sprintf("`%s` requires aws-cdk-lib %s, and `SslPolicy.%s` first shipped in aws-cdk-lib %s. Raise the requirement to %s or later, then the member can be set; Pledge does not upgrade the library.", pin.file, pin.version, m, cdkPQSince, cdkPQSince)}
					}
					cdkNote = fmt.Sprintf("`%s` allows aws-cdk-lib from %s; `SslPolicy.%s` needs %s or later, so the installed release (see the lock file) must be at least %s for the program to compile.", pin.file, pin.version, m, cdkPQSince, cdkPQSince)
				}
			}
			if l.end > len(data) || (!l.bare && string(data[l.start:l.end]) != written) {
				return nil, fmt.Errorf("aws-lb: %s changed while it was being edited", l.file)
			}
			out := append(append(append([]byte{}, data[:l.start]...), text...), data[l.end:]...)
			if l.member != "" {
				// A program: the edit swaps one enum member for another,
				// checked above against the text it replaces.
			} else if strings.HasSuffix(l.file, ".tf") {
				_, err = parseHCL(out)
			} else if strings.HasSuffix(l.file, ".tfvars") {
				_, err = parseHCLAttrs(out)
			} else {
				_, err = parseYAML(out)
			}
			if err != nil {
				return nil, fmt.Errorf("aws-lb: edit to %s produced an invalid file: %w", l.file, err)
			}
			if err := r.Write(l.file, out); err != nil {
				return nil, err
			}
			files[l.file] = true
			was := l.value
			if was == "" {
				was = "null, so " + DefaultPolicy + " applied"
			}
			step := fmt.Sprintf("Set the security policy to `%s` in `%s` line %d (was `%s`).", want, l.file, l.line, was)
			if l.member != "" {
				step = fmt.Sprintf("Set the security policy to `SslPolicy.%s` (`%s`) in `%s` line %d (was `SslPolicy.%s`, `%s`). The member needs an aws-cdk-lib release that has it.", text, want, l.file, l.line, l.member, was)
			}
			if l.via != "" {
				step += fmt.Sprintf(" `%s` in `%s` reads it through %s; every other listener that reads it changes too.", s.ep.Name, s.rel, l.via)
			}
			ch.Steps = append(ch.Steps, step)
			if target == "" {
				target, old = want, was
			}
		}
	}
	if len(files) == 0 {
		return nil, &stack.NoChange{Reason: "the listener already uses a post-quantum security policy"}
	}
	for f := range files {
		ch.Files = append(ch.Files, f)
	}
	sort.Strings(ch.Files)
	ch.Summary = fmt.Sprintf("Moves the load balancer listener %s to the post-quantum security policy %s.", s.ep.Name, target)
	ch.Notes = []string{
		fmt.Sprintf("AWS post-quantum policies still accept clients that offer only classical P-256 or X25519, and Application Load Balancers do not support custom policies. A listener on %s therefore negotiates X25519MLKEM768 with clients that offer it, but it can never pass tests T4 and T5 of the %s profile, which expect X25519-only and P-256-only clients to be refused.", target, kx.Profile),
		fmt.Sprintf("%s accepts TLS 1.2 and TLS 1.3 only, with a restricted cipher list. Clients that relied on older protocol versions or ciphers allowed by %s will stop connecting. Pledge has not tested this.", target, strings.TrimPrefix(old, "null, so ")),
		"The policy name comes from Pledge's list of AWS post-quantum policies (recorded 3 December 2026). Check it against the current AWS documentation before applying.",
	}
	if cdkNote != "" {
		ch.Notes = append(ch.Notes, cdkNote)
	}
	if kx.TLS12 == "disable" {
		ch.Notes = append(ch.Notes, "The policy file disables TLS 1.2, but Pledge's list has no post-quantum policy limited to TLS 1.3, so TLS 1.2 stays enabled on this listener.")
	}
	// Nobody is listed as affected: the post-quantum policy keeps accepting
	// the classical clients the baseline saw.
	return ch, nil
}
