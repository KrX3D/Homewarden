package integrations

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/dop251/goja"

	"github.com/KrX3D/Homewarden/internal/store"
	"github.com/KrX3D/Homewarden/internal/vault"
)

func TestSecretChecksCredentialType(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, err := vault.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := v.EncryptString("s3cret")
	for _, tc := range []struct {
		typ     string
		allowed []string
		ok      bool
	}{
		{store.CredToken, []string{"token"}, true},
		{store.CredPassword, []string{"token"}, false},
		{store.CredSSHKey, []string{"token", "password"}, false},
		{store.CredPassword, nil, true},
		{store.CredSSHKey, nil, false}, // the default leaves SSH keys out
		{store.CredSSHKey, []string{"ssh_key"}, true},
	} {
		cred, err := st.CreateCredential(context.Background(), store.Credential{Name: t.Name() + tc.typ + strconv.Itoa(len(tc.allowed)) + strconv.FormatBool(tc.ok), Type: tc.typ, Secret: enc})
		if err != nil {
			t.Fatal(err)
		}
		in := &Integration{}
		in.Settings = []Setting{{Key: "k", Type: "credential", CredentialTypes: tc.allowed}}
		c := &call{ctx: context.Background(), host: &Host{St: st, Vault: v}, in: in, vm: goja.New(),
			dev: store.Device{Config: json.RawMessage(`{"settings":{"k":` + strconv.FormatInt(cred.ID, 10) + `}}`)}}
		var got map[string]any
		func() {
			defer func() { _ = recover() }()
			got = c.secret("k")
		}()
		if (got["secret"] == "s3cret") != tc.ok {
			t.Errorf("%s with %v: got %v", tc.typ, tc.allowed, got)
		}
	}
}
