package pki

import (
	"fmt"
	"path"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/repo"
)

// detectCloudFormation finds AWS::ACMPCA::CertificateAuthority resources in
// CloudFormation templates, YAML or JSON (JSON is read as YAML flow style).
func detectCloudFormation(r *repo.Repo) []*site {
	var sites []*site
	for _, rel := range r.Files() {
		switch path.Ext(rel) {
		case ".yaml", ".yml", ".json", ".template":
		default:
			continue
		}
		data, err := r.Read(rel)
		if err != nil || !strings.Contains(string(data), "AWS::ACMPCA::CertificateAuthority") {
			continue
		}
		yf, ok := parseYAML(data)
		if !ok {
			continue
		}
		res := ymap(yf.docs[0], "Resources")
		if res == nil || res.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(res.Content); i += 2 {
			name, body := res.Content[i].Value, res.Content[i+1]
			if ystr(ymap(body, "Type")) != "AWS::ACMPCA::CertificateAuthority" {
				continue
			}
			props := ymap(body, "Properties")
			ka, sa := cmSlot(r, rel, yf, ymap(props, "KeyAlgorithm")), cmSlot(r, rel, yf, ymap(props, "SigningAlgorithm"))
			if !ka.set {
				continue
			}
			s := &site{tool: toolACMPCA, kind: authreport.KindCA}
			if !ka.readable() {
				s.unknown = "KeyAlgorithm is not a plain value (a Ref or a function)"
			} else if k, ok := acmKeys[ka.value]; ok {
				s.key = k
			} else {
				s.unknown = "KeyAlgorithm " + ka.value + " is not recognised"
			}
			s.finish(rel, res.Content[i].Line, "AWS::ACMPCA::CertificateAuthority/"+name, name)
			s.plan = func(goal keySpec) (*plan, error) {
				if !ka.readable() || !sa.readable() {
					return nil, fmt.Errorf("pki: KeyAlgorithm and SigningAlgorithm of %s must both be plain values", name)
				}
				wk, ws, err := acmWant(goal, sa.value)
				if err != nil {
					return nil, err
				}
				pl := &plan{notes: []string{acmNote}}
				if ka.value != wk {
					pl.edits = append(pl.edits, ka.replace(wk))
					pl.steps = append(pl.steps, fmt.Sprintf("Set `KeyAlgorithm` to `%s` in `%s` line %d (was `%s`).", wk, rel, ka.line, ka.value))
				}
				if sa.value != ws {
					pl.edits = append(pl.edits, sa.replace(ws))
					pl.steps = append(pl.steps, fmt.Sprintf("Set `SigningAlgorithm` to `%s` in `%s` line %d (was `%s`); it must match the key family.", ws, rel, sa.line, sa.value))
				}
				if len(pl.edits) == 0 {
					return nil, nil
				}
				return pl, nil
			}
			sites = append(sites, s)
		}
	}
	return sites
}
