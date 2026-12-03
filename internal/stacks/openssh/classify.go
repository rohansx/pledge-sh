package openssh

import (
	"fmt"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/sshprobe"
)

func hasHybrid(names []string) bool {
	for _, n := range names {
		if sshprobe.IsHybridHostKey(n) {
			return true
		}
	}
	return false
}

func fields(csv string) []string {
	var out []string
	for _, f := range strings.Split(csv, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// hostKeyState summarises the host key lines of an endpoint.
type hostKeyState struct {
	hybridKey    bool     // a HostKey line names the hybrid key file
	classicalKey []string // HostKey paths of other types
	algsSet      bool
	algsHybrid   bool // HostKeyAlgorithms admits the hybrid (or is unset)
	algsClassic  bool // HostKeyAlgorithms admits a classical algorithm (or is unset)
}

func hostKeys(ep finding.Endpoint) hostKeyState {
	var st hostKeyState
	paths, types := fields(ep.Attrs["host_keys"]), strings.Split(ep.Attrs["host_key_types"], ",")
	for i, p := range paths {
		if i < len(types) && types[i] == HybridHostKeyType {
			st.hybridKey = true
		} else {
			st.classicalKey = append(st.classicalKey, p)
		}
	}
	raw, set := ep.Attrs["hostkeyalgorithms"]
	st.algsSet = set
	st.algsHybrid, st.algsClassic = true, true
	if mod, names := SplitList(raw); set && mod == "" {
		st.algsHybrid, st.algsClassic = hasHybrid(names), false
		for _, n := range names {
			if !sshprobe.IsHybridHostKey(n) {
				st.algsClassic = true
			}
		}
	}
	return st
}

// Classify judges an SSH endpoint against the policy. It is pure; the suite
// run against the real sshd has the last word.
func Classify(ep finding.Endpoint, pol *policy.Policy, _ policy.KX) finding.Finding {
	if pol == nil {
		pol = policy.Default()
	}
	f := finding.Finding{Endpoint: ep, Status: finding.StatusFixable}
	ready := func(msg string) finding.Finding {
		f.Code, f.Status, f.Message = finding.SSHReady, finding.StatusReady, msg
		return f
	}
	v, known := versionNumber(ep.StackVersion)
	switch ep.Attrs["kind"] {
	case KindKex:
		var notAllowed []string
		hybrid := false
		for _, k := range ep.Groups {
			if sshprobe.IsPseudoKex(k) {
				continue
			}
			if k == policy.SSHKexMLKEM {
				hybrid = true
			}
			if !pol.SSH.AllowsKex(k) {
				notAllowed = append(notAllowed, k)
			}
		}
		switch {
		case known && v < policy.SSHMinKex:
			f.Code = finding.SSHTooOld
			f.Message = fmt.Sprintf("OpenSSH %s has no mlkem768x25519-sha256 (added in 9.9); it refuses to start if the name is configured.", ep.StackVersion)
			f.Fix = "Move to a release with OpenSSH 9.9 or newer, then set KexAlgorithms."
		case ep.Templated:
			f.Code = finding.SSHKexClassical
			f.Message = "KexAlgorithms comes from a template (" + ep.GroupsRaw + ") and could not be traced."
			f.Fix = "Set the list where the template gets it from."
		case !hybrid:
			f.Code = finding.SSHKexClassical
			f.Message = "The server's key exchange list has no mlkem768x25519-sha256: " + strings.Join(ep.Groups, ",") + "."
			f.Fix = "Set KexAlgorithms to the profile's list, hybrid first."
		case len(notAllowed) > 0:
			f.Code = finding.SSHKexClassical
			src := "KexAlgorithms keeps"
			if !ep.GroupsSet {
				src = "KexAlgorithms is not set, and the defaults keep"
			}
			f.Message = fmt.Sprintf("%s methods the %s profile does not allow: %s.", src, pol.SSH.Profile, strings.Join(notAllowed, ","))
			f.Fix = "Set KexAlgorithms to the profile's list."
		default:
			return ready("KexAlgorithms matches the " + string(pol.SSH.Profile) + " profile; confirmed by the SSH suite.")
		}
	case KindHostKey:
		st := hostKeys(ep)
		done := st.hybridKey && st.algsHybrid
		switch {
		case done && pol.SSH.RemoveOldHostKeys && (len(st.classicalKey) > 0 || st.algsClassic && st.algsSet):
			f.Code = finding.SSHHostKeyClassical
			f.Message = "The hybrid host key is in place and the policy asks for the classical host keys to be removed (phase 2)."
			f.Fix = "Remove the classical HostKey lines once the compatibility report is clean."
		case done:
			return ready("The server offers an ssh-mldsa44-ed25519 host key next to its existing keys; confirmed by the SSH suite.")
		case ep.Templated:
			f.Code = finding.SSHHostKeyClassical
			f.Message = "Host keys are classical (" + ep.Attrs["host_keys"] + "), and the HostKey lines are produced by template code that could not be traced."
			f.Fix = "Add the hybrid host key where the template decides which keys to load."
		case !pol.SSH.Rotate():
			f.Code, f.Status = finding.SSHHostKeyClassical, finding.StatusRecorded
			f.Message = "Host keys are classical; host key rotation is switched off in the policy (ssh.rotate_host_keys)."
		case known && v < policy.SSHMinHostKey:
			f.Code = finding.SSHTooOld
			f.Message = fmt.Sprintf("OpenSSH %s has no ssh-mldsa44-ed25519 host keys (final in 10.6); it refuses to start if the name is configured.", ep.StackVersion)
			if v >= 1004 {
				f.Message += " 10.4 and 10.5 only have an experimental @openssh.com variant whose keys must be regenerated."
			}
			f.Fix = "Move to OpenSSH 10.6 or newer, then add the hybrid host key."
		default:
			f.Code = finding.SSHHostKeyClassical
			f.Message = "The server has no ssh-mldsa44-ed25519 host key"
			if ep.Attrs["host_keys"] != "" {
				f.Message += " (HostKey: " + ep.Attrs["host_keys"] + ")"
			}
			if st.algsSet && !st.algsHybrid {
				f.Message += "; HostKeyAlgorithms is pinned to " + ep.Attrs["hostkeyalgorithms"]
			}
			f.Message += "."
			f.Fix = "Add the hybrid host key and keep the existing keys (phase 1 of the staged rotation)."
		}
	case KindClient:
		f.Status = finding.StatusRecorded
		var kexPinned, hostPinned []string
		for _, pin := range strings.Split(ep.Attrs["pins"], "\n") {
			p := strings.SplitN(pin, "|", 3)
			if len(p) != 3 {
				continue
			}
			mod, names := SplitList(p[2])
			if mod != "" || strings.Contains(p[2], "{") {
				continue
			}
			switch p[1] {
			case "kexalgorithms":
				ok := false
				for _, n := range names {
					ok = ok || n == policy.SSHKexMLKEM
				}
				if !ok {
					kexPinned = append(kexPinned, p[0])
				}
			case "hostkeyalgorithms":
				if !hasHybrid(names) {
					hostPinned = append(hostPinned, p[0])
				}
			}
		}
		switch {
		case ep.Templated && len(kexPinned)+len(hostPinned) == 0:
			f.Code = finding.SSHKexClassical
			f.Message = "This client configuration pins algorithms through template expressions that were not traced."
			f.Fix = "Check that the rendered lists include mlkem768x25519-sha256 and ssh-mldsa44-ed25519."
		case len(kexPinned) > 0:
			f.Code = finding.SSHKexClassical
			f.Message = "This client configuration pins KexAlgorithms without mlkem768x25519-sha256 for Host " + strings.Join(kexPinned, ", ") + "."
			f.Fix = "Add the hybrid to the pinned list, or remove the pin."
		case len(hostPinned) > 0:
			f.Code = finding.SSHHostKeyClassical
			f.Message = "This client configuration pins HostKeyAlgorithms without ssh-mldsa44-ed25519 for Host " + strings.Join(hostPinned, ", ") + ": it cannot accept a rotated host key."
			f.Fix = "Add ssh-mldsa44-ed25519 to the pinned list before the servers drop their old keys."
		default:
			return ready("The pinned client algorithms include the hybrids.")
		}
	case KindUserKey, KindKnownHost:
		f.Status = finding.StatusRecorded
		if ep.Attrs["post_quantum"] == "true" {
			return ready("The key is an ssh-mldsa44-ed25519 key.")
		}
		f.Code = finding.SSHUserKeyClassical
		what := "Public key"
		if ep.Attrs["kind"] == KindKnownHost {
			what = "Trusted host key for " + ep.Attrs["hosts"]
		}
		f.Message = fmt.Sprintf("%s is %s (%s, from %s).", what, ep.Attrs["algorithm"], ep.Attrs["key_type"], ep.Attrs["source"])
		if c := pol.Classify(strings.SplitN(ep.Attrs["algorithm"], " ", 2)[0]); c != policy.Unknown {
			f.Message += " The policy classes it as " + string(c) + "."
		}
		if n := ep.Attrs["note"]; n != "" {
			f.Message += " " + n
		}
		f.Fix = "Rotate to an ssh-mldsa44-ed25519 key; the new key pair is generated by its owner, never by Pledge."
	default:
		f.Code, f.Status, f.Message = finding.SSHKexClassical, finding.StatusUnverified, "Unknown SSH endpoint kind."
	}
	return f
}
