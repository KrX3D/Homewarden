package integrations

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/KrX3D/Homewarden/internal/store"
	"github.com/KrX3D/Homewarden/internal/vault"
)

func TestDockerSortVersionTags(t *testing.T) {
	res := runPure(t, "docker", "sortVersionTags", map[string]any{"limit": 4, "tags": []string{
		"latest", "6", "1.4.2", "1.10.0", "v2", "sha-abc123", "1.10.0-amd64", "1.9.9-ls12", "2026.11.01", "1.4.2.sig", "edge"}})
	want := []any{"2026.11.01", "1.10.0", "1.9.9-ls12", "1.4.2"}
	if !reflect.DeepEqual(res["tags"], want) {
		t.Fatalf("got %v want %v", res["tags"], want)
	}
}

func TestGitHubToken(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, _ := vault.Load(dir)
	h := &Host{St: st, Vault: v}
	if h.GitHubToken(ctx) != "" {
		t.Fatal("token without setting")
	}
	sec, _ := v.EncryptString("ghp_test\n")
	c, _ := st.CreateCredential(ctx, store.Credential{Name: "GitHub", Type: store.CredToken, Secret: sec})
	b, _ := json.Marshal(GitHubSetting{CredentialID: c.ID})
	_ = st.SetSetting(ctx, "github", string(b))
	if got := h.GitHubToken(ctx); got != "ghp_test" {
		t.Fatalf("token %q", got)
	}
	if n, _ := st.CredentialUsage(ctx, c.ID); n != 1 {
		t.Fatalf("usage %d", n)
	}
}
