package vault

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeySourceAndFingerprint(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOMEWARDEN_MASTER_KEY", "")
	v, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v.Source != "file" || len(v.Fingerprint) != 16 {
		t.Fatalf("source %q fingerprint %q", v.Source, v.Fingerprint)
	}
	again, _ := Load(dir)
	if again.Fingerprint != v.Fingerprint {
		t.Fatal("same key, different fingerprint")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "master.key"))
	t.Setenv("HOMEWARDEN_MASTER_KEY", string(raw[:len(raw)-1]))
	env, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if env.Source != "env" || env.Fingerprint != v.Fingerprint {
		t.Fatalf("env: source %q fingerprint %q, want %q", env.Source, env.Fingerprint, v.Fingerprint)
	}
}
