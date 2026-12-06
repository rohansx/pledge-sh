// Package repo gives detectors and recipes a view of a working copy that
// never exposes private keys or secrets.
package repo

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Repo is a working copy on disk.
type Repo struct {
	Root  string
	files []string
}

// Open returns a view of the working copy at root.
func Open(root string) *Repo { return &Repo{Root: root} }

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".terraform": true, "target": true,
	"dist": true, ".venv": true, "venv": true, "__pycache__": true, ".pledge-work": true, "third_party": true,
}

var secretRE = regexp.MustCompile(`(?i)(^|/)(` +
	`id_(rsa|dsa|ecdsa|ed25519|mldsa[0-9a-z_]*)|` +
	`ssh_host_[a-z0-9_]+_key|` +
	`[^/]*\.(key|p12|pfx|jks|keystore|kdbx|ppk)|` +
	`[^/]*(private|privkey|priv)[^/]*\.pem|` +
	`\.env(\.[^/]*)?|` +
	`[^/]*secrets?\.(ya?ml|json|env|txt|tfvars)|` +
	`[^/]*\.tfstate(\.backup)?|` +
	`credentials(\.[a-z]+)?|\.netrc|\.npmrc|\.pypirc|htpasswd|\.htpasswd` +
	`)$`)

// sourceCredentialsRE is a source file named credentials.*: code that
// loads or uses credentials (and often signs tokens), not a credentials
// store. It is read like any other source file.
var sourceCredentialsRE = regexp.MustCompile(`(?i)(^|/)credentials\.(py|go|js|mjs|cjs|ts|tsx|java|kt|rs|rb|cs|php|swift|scala)$`)

// ErrSecret is returned when a path matches a key or secret pattern.
var ErrSecret = errors.New("repo: path matches a key or secret pattern and is never read")

// IsSecretPath reports whether a repository path is excluded from reading.
// Public material (certificates, *.pub keys) is not secret.
func IsSecretPath(rel string) bool {
	rel = filepath.ToSlash(rel)
	if sourceCredentialsRE.MatchString(rel) {
		return false
	}
	if strings.HasSuffix(rel, ".pub") || strings.HasSuffix(rel, ".example") || strings.HasSuffix(rel, ".sample") || strings.HasSuffix(rel, ".template") {
		return false
	}
	return secretRE.MatchString(rel)
}

// Files lists regular files, relative to the root, skipping dependency
// directories, secrets, binaries and anything over 1 MiB.
func (r *Repo) Files() []string {
	if r.files != nil {
		return r.files
	}
	var out []string
	filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != r.Root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(r.Root, p)
		rel = filepath.ToSlash(rel)
		if IsSecretPath(rel) {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > 1<<20 {
			return nil
		}
		out = append(out, rel)
		return nil
	})
	sort.Strings(out)
	r.files = out
	return out
}

// Read returns a file's content, refusing secret paths and paths outside the root.
func (r *Repo) Read(rel string) ([]byte, error) {
	abs, err := r.abs(rel)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(abs)
}

// Exists reports whether a readable, non-secret file exists.
func (r *Repo) Exists(rel string) bool {
	abs, err := r.abs(rel)
	if err != nil {
		return false
	}
	st, err := os.Stat(abs)
	return err == nil && st.Mode().IsRegular()
}

// Write replaces a file's content, keeping its mode.
func (r *Repo) Write(rel string, data []byte) error {
	abs, err := r.abs(rel)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if st, err := os.Stat(abs); err == nil {
		mode = st.Mode().Perm()
	} else if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}
	r.files = nil
	return os.WriteFile(abs, data, mode)
}

func (r *Repo) abs(rel string) (string, error) {
	rel = filepath.ToSlash(filepath.Clean(rel))
	if rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
		return "", errors.New("repo: path escapes the working copy: " + rel)
	}
	if IsSecretPath(rel) {
		return "", ErrSecret
	}
	abs := filepath.Join(r.Root, filepath.FromSlash(rel))
	// Refuse symlinks that lead out of the working copy.
	// Both sides are made absolute first: with a relative root (".") the
	// resolved path would never carry the root as a prefix.
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		resolved, _ = filepath.Abs(resolved)
		root, _ := filepath.EvalSymlinks(r.Root)
		root, _ = filepath.Abs(root)
		if resolved != root && !strings.HasPrefix(resolved, root+string(filepath.Separator)) {
			return "", errors.New("repo: path escapes the working copy: " + rel)
		}
	}
	return abs, nil
}

// Match returns files whose base name matches any of the glob patterns.
func (r *Repo) Match(patterns ...string) []string {
	var out []string
	for _, f := range r.Files() {
		base := filepath.Base(f)
		for _, p := range patterns {
			if ok, _ := filepath.Match(p, base); ok {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// LineOf returns the 1-based line number of a byte offset.
func LineOf(data []byte, offset int) int {
	if offset > len(data) {
		offset = len(data)
	}
	return 1 + strings.Count(string(data[:offset]), "\n")
}
