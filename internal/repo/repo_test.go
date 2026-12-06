package repo

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSecretPaths(t *testing.T) {
	secret := []string{"deploy/tls/server.key", "id_rsa", ".ssh/id_ed25519", ".env", "config/.env.production",
		"k8s/secrets.yaml", "terraform.tfstate", "credentials", ".aws/credentials", "gcp/credentials.json", "credentials.yml", "credentials.ini", "certs/privkey.pem", "a/private-key.pem", "etc/ssh/ssh_host_ed25519_key", "store.p12", ".npmrc"}
	public := []string{"deploy/tls/server.crt", "certs/fullchain.pem", "id_rsa.pub", "nginx.conf", "etc/ssh/ssh_host_ed25519_key.pub",
		".env.example", "keys.go", "docs/secrets.md", "sshd_config",
		"apns2/credentials.py", "auth/credentials.go", "src/credentials.ts", "lib/Credentials.java", "credentials.rs"}
	for _, p := range secret {
		if !IsSecretPath(p) {
			t.Errorf("%s should be secret", p)
		}
	}
	for _, p := range public {
		if IsSecretPath(p) {
			t.Errorf("%s should be readable", p)
		}
	}
}

func TestReadGuards(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "node_modules/x"), 0o755)
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte("events {}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "server.key"), []byte("PRIVATE"), 0o600)
	os.WriteFile(filepath.Join(dir, "node_modules/x/a.conf"), []byte("x"), 0o644)
	os.Symlink("/etc/passwd", filepath.Join(dir, "link.conf"))
	r := Open(dir)
	if got := r.Files(); len(got) != 1 || got[0] != "nginx.conf" {
		t.Fatalf("Files = %v", got)
	}
	if _, err := r.Read("server.key"); !errors.Is(err, ErrSecret) {
		t.Fatalf("secret read: %v", err)
	}
	if _, err := r.Read("../outside"); err == nil {
		t.Fatal("escape allowed")
	}
	if _, err := r.Read("link.conf"); err == nil {
		t.Fatal("symlink escape allowed")
	}
	if err := r.Write("server.key", []byte("x")); !errors.Is(err, ErrSecret) {
		t.Fatal("secret write allowed")
	}
	if err := r.Write("conf/new.conf", []byte("a")); err != nil {
		t.Fatal(err)
	}
	if len(r.Files()) != 2 {
		t.Fatal("file cache not refreshed")
	}
}

// A working copy opened as "." (the default directory of every command)
// reads its files: the symlink check compares absolute paths.
func TestReadRelativeRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "f.conf"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	r := Open(".")
	if got, err := r.Read("a/f.conf"); err != nil || string(got) != "x" {
		t.Fatalf("%q %v", got, err)
	}
	if !r.Exists("a/f.conf") {
		t.Fatal("Exists")
	}
	if err := os.Symlink("/etc/hostname", filepath.Join(dir, "out")); err == nil {
		if _, err := r.Read("out"); err == nil {
			t.Fatal("a symlink out of the working copy was read")
		}
	}
}
