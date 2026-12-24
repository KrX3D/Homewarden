package backup

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KrX3D/Homewarden/internal/store"
	"github.com/KrX3D/Homewarden/internal/vault"
)

// TestSMBLive runs every target operation against a real share, e.g. a Samba container:
// HW_SMB_HOST, HW_SMB_SHARE, HW_SMB_USER, HW_SMB_PASS. It only touches folder hw-test.
func TestSMBLive(t *testing.T) {
	host := os.Getenv("HW_SMB_HOST")
	if host == "" {
		t.Skip("HW_SMB_HOST not set")
	}
	ctx, dir := context.Background(), t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, err := vault.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	open := func(pass string) (Target, error) {
		enc, _ := v.EncryptString(pass)
		c, err := st.CreateCredential(ctx, store.Credential{Name: "smb" + pass, Type: store.CredPassword, Username: os.Getenv("HW_SMB_USER"), Secret: enc})
		if err != nil {
			t.Fatal(err)
		}
		return openSMB(ctx, st, v, Config{Host: host, Share: os.Getenv("HW_SMB_SHARE"), Folder: "hw-test", CredentialID: c.ID})
	}
	if _, err := open("definitely-wrong"); err == nil {
		t.Error("wrong password accepted")
	}
	tg, err := open(os.Getenv("HW_SMB_PASS"))
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	if names, err := tg.List(ctx, "missing"); err != nil || len(names) != 0 {
		t.Errorf("missing folder: %v %v", names, err)
	}
	body := strings.Repeat("0123456789abcdef", 200_000) // several SMB writes
	for range 2 {                                       // the second one replaces the file
		if n, err := tg.Put(ctx, "dev/ä b.zip", strings.NewReader(body)); err != nil || n != int64(len(body)) {
			t.Fatalf("put: %d %v", n, err)
		}
	}
	if names, err := tg.List(ctx, "dev"); err != nil || !slices.Equal(names, []string{"ä b.zip"}) {
		t.Errorf("list: %q %v", names, err)
	}
	f, err := tg.Open(ctx, "dev/ä b.zip")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(got) != body {
		t.Errorf("read back %d bytes: %v", len(got), err)
	}
	if err := tg.Remove(ctx, "dev/ä b.zip"); err != nil {
		t.Error(err)
	}
	if names, _ := tg.List(ctx, "dev"); len(names) != 0 {
		t.Errorf("after remove: %q", names)
	}
}
