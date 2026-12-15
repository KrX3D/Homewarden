package jobs

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/KrX3D/Homewarden/internal/events"
	"github.com/KrX3D/Homewarden/internal/store"
)

// The same LXC in the inbox twice, from UniFi (client list, with the user's alias) and
// from Proxmox (guest list). Whichever integration scans, the Proxmox entry stays and
// takes the alias.
func TestCombineAcrossIntegrations(t *testing.T) {
	for _, observer := range []bool{false, true} {
		ctx := context.Background()
		st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
		if err != nil {
			t.Fatal(err)
		}
		udm, _ := st.CreateDevice(ctx, store.Device{Name: "UDM SE", Kind: "unifi"})
		pve, _ := st.CreateDevice(ctx, store.Device{Name: "Proxmox", Kind: "proxmox"})
		u, p := udm.ID, pve.ID
		fromUniFi, _ := st.CreateDevice(ctx, store.Device{Name: "Proxmox - nGinX", Host: "192.168.90.203", MAC: "bc:24:11:ff:77:5b",
			ParentID: &u, Status: store.StatusDiscovered, Source: "unifi:" + itoa(u), ExternalID: "client:bc:24:11:ff:77:5b"})
		fromPVE, _ := st.CreateDevice(ctx, store.Device{Name: "nginxproxymanager", Host: "192.168.90.203", MAC: "bc:24:11:ff:77:5b",
			ParentID: &p, Status: store.StatusDiscovered, Source: "proxmox:" + itoa(p), ExternalID: "lxc/103"})
		br := events.New()
		sw := &Software{St: st, Events: br}

		var got store.Device
		if observer { // UniFi scan: the UniFi entry is the child, it carries network details
			f := discovered{ExternalID: "client:bc:24:11:ff:77:5b", MAC: "bc:24:11:ff:77:5b", Host: "192.168.90.203", Network: json.RawMessage(`{"via":"wired"}`)}
			got = sw.combine(ctx, fromUniFi, udm, "unifi:"+itoa(u), f)
		} else {
			f := discovered{ExternalID: "lxc/103", MAC: "bc:24:11:ff:77:5b", Host: "192.168.90.203"}
			got = sw.combine(ctx, fromPVE, pve, "proxmox:"+itoa(p), f)
		}
		if got.ID != fromPVE.ID {
			t.Fatalf("observer=%v: kept %d, want the Proxmox entry %d", observer, got.ID, fromPVE.ID)
		}
		if _, err := st.Device(ctx, fromUniFi.ID); err == nil {
			t.Fatalf("observer=%v: UniFi copy still there", observer)
		}
		d, _ := st.Device(ctx, fromPVE.ID)
		if d.Name != "Proxmox - nGinX" {
			t.Fatalf("observer=%v: alias not kept, name %q", observer, d.Name)
		}
		st.Close()
	}
}

// A UniFi client still in the inbox whose container was added from the Docker host
// already: same address, and its MAC is the one Docker derived from that address before
// the container was recreated (02:42 + IP). The inbox copy goes, the added container
// keeps its name and gets the network details. A client with a foreign MAC at the same
// address (another machine that had the IP) stays.
func TestCombineClientWithAddedContainer(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	udm, _ := st.CreateDevice(ctx, store.Device{Name: "UDM SE", Kind: "unifi"})
	dh, _ := st.CreateDevice(ctx, store.Device{Name: "KrX-NaS Docker", Kind: "docker"})
	u, d := udm.ID, dh.ID
	gitea, _ := st.CreateDevice(ctx, store.Device{Name: "Gitea", Host: "192.168.90.70", MAC: "e2:4c:12:1d:be:3a",
		ParentID: &d, Status: store.StatusActive, Source: "docker:" + itoa(d), ExternalID: "Gitea"})
	client, _ := st.CreateDevice(ctx, store.Device{Name: "Unraid - Gitea", Host: "192.168.90.70", MAC: "02:42:c0:a8:5a:46",
		ParentID: &u, Status: store.StatusDiscovered, Source: "unifi:" + itoa(u), ExternalID: "client:02:42:c0:a8:5a:46"})
	sw := &Software{St: st, Events: events.New()}
	f := discovered{ExternalID: "client:02:42:c0:a8:5a:46", MAC: "02:42:c0:a8:5a:46", Host: "192.168.90.70", Network: json.RawMessage(`{"via":"wired"}`)}
	if got := sw.combine(ctx, client, udm, "unifi:"+itoa(u), f); got.ID != gitea.ID {
		t.Fatalf("kept %d, want the container %d", got.ID, gitea.ID)
	}
	if _, err := st.Device(ctx, client.ID); err == nil {
		t.Fatal("inbox copy still there")
	}
	if g, _ := st.Device(ctx, gitea.ID); g.Name != "Gitea" {
		t.Fatalf("name changed to %q", g.Name)
	}
	if ni, _ := st.NetworkInfoFor(ctx, gitea.ID); len(ni) == 0 {
		t.Fatal("network details not moved to the container")
	}

	other, _ := st.CreateDevice(ctx, store.Device{Name: "Laptop", Host: "192.168.90.70", MAC: "aa:bb:cc:dd:ee:ff",
		ParentID: &u, Status: store.StatusDiscovered, Source: "unifi:" + itoa(u), ExternalID: "client:aa:bb:cc:dd:ee:ff"})
	f = discovered{ExternalID: "client:aa:bb:cc:dd:ee:ff", MAC: "aa:bb:cc:dd:ee:ff", Host: "192.168.90.70", Network: json.RawMessage(`{"via":"wifi"}`)}
	if got := sw.combine(ctx, other, udm, "unifi:"+itoa(u), f); got.ID != other.ID {
		t.Fatalf("foreign MAC merged into %d", got.ID)
	}
}
