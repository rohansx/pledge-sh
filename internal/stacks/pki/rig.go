package pki

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
)

// SuiteName is the registered test suite that judges this stack's rigs.
const SuiteName = "auth"

const (
	rigPort    = 8443
	rigDir     = "/tmp/pledge-auth"
	rigName    = "pledge-throwaway.test"
	specEnv    = "PLEDGE_AUTH_SPEC"
	genScript  = "/pledge/generate.sh"
	rigImage   = sandbox.OpenSSL35Image
	rigImageIs = "OpenSSL 3.5"
)

// rigSpec is what the suite needs to know about the endpoint. It travels in
// the rig's environment because a suite sees only the rig.
type rigSpec struct {
	ID      string `json:"id"`
	Tool    string `json:"tool"`
	Kind    string `json:"kind"`
	Key     string `json:"key"`      // the endpoint's configured key type
	CAKey   string `json:"ca_key"`   // throwaway CA key type
	LeafKey string `json:"leaf_key"` // throwaway leaf key type
}

// genpkeyArgs renders a key type as openssl genpkey arguments. Every value
// is produced here from numbers, never copied from the repository.
func genpkeyArgs(k keySpec) (string, bool) {
	switch k.Algo {
	case "RSA":
		if k.Bits >= 1024 && k.Bits <= 8192 {
			return fmt.Sprintf("-algorithm RSA -pkeyopt rsa_keygen_bits:%d", k.Bits), true
		}
	case "ECDSA":
		if k.Bits == 256 || k.Bits == 384 || k.Bits == 521 {
			return fmt.Sprintf("-algorithm EC -pkeyopt ec_paramgen_curve:P-%d", k.Bits), true
		}
	case "Ed25519":
		return "-algorithm ED25519", true
	case "ML-DSA":
		if k.Bits == 44 || k.Bits == 65 || k.Bits == 87 {
			return fmt.Sprintf("-algorithm ML-DSA-%d", k.Bits), true
		}
	}
	return "", false
}

func script(caArgs, leafArgs string) string {
	return `#!/bin/sh
# Written by Pledge. The keys below are throwaway keys: they are generated
# inside this container, never leave it, and die with it.
W=` + rigDir + `
mkdir -p "$W" && cd "$W" || exit 1
gen() {
  set -e
  openssl genpkey ` + caArgs + ` -out ca.key
  openssl req -x509 -new -key ca.key -subj "/O=Pledge test, not for production/CN=Pledge throwaway CA" -days 3 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
  openssl genpkey ` + leafArgs + ` -out leaf.key
  openssl req -new -key leaf.key -subj "/O=Pledge test, not for production/CN=` + rigName + `" -out leaf.csr
  printf 'subjectAltName=DNS:` + rigName + `,DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > ext.cnf
  openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3 -extfile ext.cnf -out leaf.crt
  openssl verify -CAfile ca.crt leaf.crt
}
( gen ) > gen.log 2>&1
echo $? > gen.rc
if [ "$(cat gen.rc)" = "0" ]; then
  exec openssl s_server -accept ` + fmt.Sprint(rigPort) + ` -cert leaf.crt -key leaf.key -CAfile ca.crt -www
fi
# Generation failed. Keep a listener up so the suite can read gen.log and
# report the failure as a test result instead of a container that died.
exec openssl s_server -accept ` + fmt.Sprint(rigPort) + ` -nocert -www
`
}

var opensslVersionRE = regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+)`)

// Rig implements stack.Rigger. The rig does not start the customer's CA or
// cluster: it starts the pinned OpenSSL image, which generates a throwaway
// CA and leaf with the configured parameters and serves TLS with the leaf.
func (Stack) Rig(r *repo.Repo, ep finding.Endpoint) ([]*stack.Rig, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, &stack.ErrNoRig{Reason: err.Error()}
	}
	if s.tool == toolX509 || s.plan == nil {
		return nil, &stack.ErrNoRig{Reason: "This endpoint is inventory (a committed certificate or public key, or a public issuer); there is no configuration to exercise."}
	}
	if !s.key.known() {
		return nil, &stack.ErrNoRig{Reason: "The key type cannot be read from the repository (" + s.unknown + "), so there are no parameters to exercise. No change is made."}
	}
	ca, leaf := s.key, s.key
	caNote := ""
	if s.kind == authreport.KindLeaf {
		switch {
		case s.caKey.known():
			ca = s.caKey
			caNote = fmt.Sprintf("The throwaway CA uses %s, the key type configured for the CA that issues this certificate (%s).", ca.Name(), s.ep.Attrs["ca"])
			if s.ep.Attrs["ca"] == "" {
				caNote = fmt.Sprintf("The throwaway CA uses %s, as the certificate is self-signed.", ca.Name())
			}
		default:
			caNote = "The repository does not say which CA issues this certificate, so the throwaway CA uses the same key type as the leaf."
		}
	} else {
		caNote = "The throwaway leaf uses the same key type as the CA; the leaves this CA really issues are separate endpoints."
	}
	caArgs, ok1 := genpkeyArgs(ca)
	leafArgs, ok2 := genpkeyArgs(leaf)
	if !ok1 || !ok2 {
		return nil, &stack.ErrNoRig{Reason: fmt.Sprintf("OpenSSL in the test image cannot generate the configured key type (%s with CA %s), so the parameters cannot be exercised. No change is made.", leaf.Name(), ca.Name())}
	}
	spec, _ := json.Marshal(rigSpec{ID: s.ep.ID, Tool: s.tool, Kind: s.kind, Key: s.key.Name(), CAKey: ca.Name(), LeafKey: leaf.Name()})
	notes := []string{fmt.Sprintf("parameters: The customer's certificate authority, cluster and issuing tool (%s) were not started. Only the configured key parameters were exercised: %s generated a throwaway CA (%s) and leaf (%s) with them and served TLS with the leaf.",
		s.tool, rigImageIs, ca.Name(), leaf.Name()), caNote}
	if s.tool != toolOpenSSL && s.tool != toolOpenSSLCnf {
		notes = append(notes, fmt.Sprintf("%s itself was not run, so this does not prove that %s accepts the edited file; the recipe writes only values its documentation lists.", s.tool, s.tool))
	}
	return []*stack.Rig{{
		Image:      rigImage,
		Entrypoint: "sh",
		Cmd:        []string{genScript},
		Files:      []stack.FileMount{{Container: genScript, Content: []byte(script(caArgs, leafArgs)), Mode: 0o755}},
		Env:        map[string]string{specEnv: string(spec)},
		Port:       rigPort,
		ServerName: rigName,
		Suite:      SuiteName,
		VersionCmd: []string{"openssl", "version"},
		ParseVersion: func(out string) stack.LiveFacts {
			lf := stack.LiveFacts{}
			if m := opensslVersionRE.FindStringSubmatch(out); m != nil {
				lf.LibraryVersion = m[1]
			}
			return lf
		},
		Notes: notes,
	}}, nil
}

func isMLDSA(name string) bool { return strings.HasPrefix(name, "ML-DSA") }
