package integrations

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	builtin "github.com/KrX3D/Homewarden/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
)

// Output of DRIFT_SH as Unraid prints it, with one finding of every kind.
const unraidDriftRaw = `@@flash
flashExport="e"
flashSecurity="public"
@@ident
NAME="KrX-NaS"
USE_NETBIOS="yes"
USE_UPNP="yes"
@@user
mounted
@@shares
appdata|1|e|public
Daten|1|e|private
isofiles|1|-|public
testA54hj5luZtlorr494|0|e|public
@@autostart
Gitea
AdGuard-Home 10
@@docker
/Gitea|gitea/gitea|0|bind=/mnt/user/appdata/gitea;
/AdGuard-Home|adguard/adguardhome:latest|1|bind=/mnt/user/appdata/adguard;
/postgresql17|postgres:17|1|bind=/mnt/user/appdata/postgres;
/homepage|ghcr.io/gethomepage/homepage:latest|0|bind=/var/run/docker.sock;
/netbootxyz|netbootxyz/netbootxyz@sha256:abc|0|volume=/var/lib/docker/volumes/x;
/emqx|192.168.90.70:3000/krx/emqx|1|volume=/var/lib/docker/volumes/emqx;
`

func runUnraidDrift(t *testing.T, raw, ignore string) map[string]any {
	t.Helper()
	return runUnraidFn(t, "driftFindings", map[string]any{"raw": raw, "ignore": ignore})
}

// runUnraidFn calls one of the unraid script's pure functions with arg.
func runUnraidFn(t *testing.T, fn string, arg any) map[string]any {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := NewRegistry(dir, st, builtin.FS)
	in, err := r.Install(context.Background(), BuiltinSource, "unraid")
	if err != nil {
		t.Fatal(err)
	}
	h := &Host{St: st}
	out, err := h.Call(context.Background(), in, store.Device{ID: 1, Name: "nas", Config: json.RawMessage(`{}`)}, fn, arg, func(l string) { t.Log(l) })
	if err != nil {
		t.Fatal(err)
	}
	var res map[string]any
	json.Unmarshal(out, &res)
	return res
}

func TestUnraidDrift(t *testing.T) {
	res := runUnraidDrift(t, unraidDriftRaw, "")
	want := map[string]any{
		"public_flash":    "flash",
		"public_shares":   "appdata, testA54hj5luZtlorr494",
		"smb1_on":         "NetBIOS",
		"upnp_on":         "UPnP",
		"autostart_off":   "emqx, homepage, netbootxyz, postgresql17",
		"no_healthcheck":  "Gitea, homepage, netbootxyz",
		"latest_tag":      "AdGuard-Home (adguard/adguardhome:latest), emqx (192.168.90.70:3000/krx/emqx), Gitea (gitea/gitea)",
		"stale_share_cfg": "testA54hj5luZtlorr494.cfg",
	}
	if !reflect.DeepEqual(res["details"], want) {
		t.Fatalf("details:\n got %v\nwant %v", res["details"], want)
	}
	if w := res["warnings"].([]any); len(w) != 8 || w[0] != "public_flash" || w[7] != "stale_share_cfg" {
		t.Fatalf("warnings: %v", w)
	}
}

func TestUnraidDriftIgnoreAndClean(t *testing.T) {
	res := runUnraidDrift(t, unraidDriftRaw, "flash:public, homepage, netbootxyz:autostart,\n emqx : autostart, POSTGRESQL17:autostart, testA54hj5luZtlorr494:cfg")
	d := res["details"].(map[string]any)
	if _, ok := d["public_flash"]; ok {
		t.Fatalf("flash:public ignored, got %v", d)
	}
	if d["autostart_off"] != nil || d["no_healthcheck"] != "Gitea, netbootxyz" || d["stale_share_cfg"] != nil || d["public_shares"] != "appdata, testA54hj5luZtlorr494" {
		t.Fatalf("details: %v", d)
	}
	// Fixed server: array stopped (no /mnt/user), everything private, nothing running.
	clean := "@@flash\nflashExport=\"e\"\nflashSecurity=\"private\"\n@@ident\nUSE_NETBIOS=\"no\"\nUSE_UPNP=\"no\"\n@@user\n@@shares\nold|0|e|private\n@@autostart\n@@docker\n"
	if w := runUnraidDrift(t, clean, "")["warnings"].([]any); len(w) != 0 {
		t.Fatalf("want no warnings, got %v", w)
	}
}

// Checks added for the homelab audit leftovers: privileged containers, no notification
// agent, templates without a container, docker.img filling up.
const unraidDriftRawNew = `@@docker
/AdGuard-Home|adguard/adguardhome:v0.107.55|1|bind=/mnt/user/appdata/adguard;|true
/wled-backup|ghcr.io/x/wled-backup:1.0|1|bind=/mnt/user/appdata/wled;|true
/Gitea|gitea/gitea:1.22|1|bind=/mnt/user/appdata/gitea;|false
@@autostart
AdGuard-Home
wled-backup
Gitea
@@agents
@@templates
AdGuard-Home
Gitea
old-plex
Homematic
@@all
AdGuard-Home
wled-backup
Gitea
@@dockerimg
/dev/loop2 78%
`

func TestUnraidDriftNewChecks(t *testing.T) {
	res := runUnraidFn(t, "driftFindings", map[string]any{"raw": unraidDriftRawNew, "dockerImgPercent": 75})
	want := map[string]any{
		"privileged":      "AdGuard-Home, wled-backup",
		"no_notify_agent": "Settings, Notifications",
		"stale_template":  "Homematic, old-plex",
		"docker_img_full": "78%",
	}
	if !reflect.DeepEqual(res["details"], want) {
		t.Fatalf("details:\n got %v\nwant %v", res["details"], want)
	}
	res = runUnraidFn(t, "driftFindings", map[string]any{"raw": unraidDriftRawNew + "@@agents\nTelegram.sh\n", "dockerImgPercent": 80,
		"ignore": "wled-backup:privileged, old-plex:template, homematic"})
	want = map[string]any{"privileged": "AdGuard-Home"}
	if !reflect.DeepEqual(res["details"], want) {
		t.Fatalf("with agent, higher limit and ignores:\n got %v\nwant %v", res["details"], want)
	}
}

// Temperatures use Unraid's own limits: per disk, else the global HDD/SSD values.
func TestUnraidDiskFindings(t *testing.T) {
	disks := `["parity"]
name="parity"
device="sdb"
status="DISK_OK"
rotational="1"
temp="52"
["cache"]
name="cache"
device="nvme0n1"
status="DISK_OK"
rotational="0"
temp="62"
["disk1"]
name="disk1"
device="sdc"
status="DISK_OK"
rotational="1"
temp="47"
maxTemp="46"
["disk2"]
name="disk2"
device="sdd"
status="DISK_DSBL"
numErrors="3"
temp="*"
`
	dyn := "[display]\nhot=\"45\"\nmax=\"55\"\nhotssd=\"60\"\nmaxssd=\"70\"\n"
	res := runUnraidFn(t, "diskFindings", map[string]any{"disks": disks, "dynamix": dyn})
	if got, want := res["problems"], []any{"disk1 47 C (limit 46)", "disk2 DISK_DSBL 3 errors"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("problems %v, want %v", got, want)
	}
	// Without dynamix.cfg: 55 C for disks, 70 C for SSDs/NVMe; disk1 keeps its own limit.
	res = runUnraidFn(t, "diskFindings", map[string]any{"disks": disks, "dynamix": ""})
	if got, want := res["problems"], []any{"disk1 47 C (limit 46)", "disk2 DISK_DSBL 3 errors"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults: problems %v, want %v", got, want)
	}
}

func TestUnraidParsePluginsAndVMs(t *testing.T) {
	res := runUnraidFn(t, "parsePlugins", map[string]any{"raw": "ca.backup2.plg|2024.03.01|2024.11.20\nunassigned.devices.plg|2024.11.01|2024.11.01\nbroken.plg||\n"})
	got, _ := json.Marshal(res["plugins"])
	want := `[{"file":"ca.backup2.plg","local":"2024.03.01","remote":"2024.11.20"},{"file":"unassigned.devices.plg","local":"2024.11.01","remote":"2024.11.01"},{"file":"broken.plg","local":"","remote":""}]`
	if string(got) != want {
		t.Fatalf("plugins %s", got)
	}
	vms := runUnraidFn(t, "parseVMs", map[string]any{"raw": "Home Assistant|running|52:54:00:aa:bb:cc\nWin 11|shut off|\n"})
	var wantVMs any
	json.Unmarshal([]byte(`[{"externalId":"vm/Home Assistant","name":"Home Assistant","host":"","mac":"52:54:00:aa:bb:cc","kind":"generic","state":"running","group":"VMs"},`+
		`{"externalId":"vm/Win 11","name":"Win 11","host":"","mac":"","kind":"generic","state":"stopped","group":"VMs"}]`), &wantVMs)
	if !reflect.DeepEqual(vms["vms"], wantVMs) {
		t.Fatalf("vms %v", vms["vms"])
	}
}

// A container updated outside Unraid keeps its old "local" digest in Unraid's status
// file; statusFixes sets it to the digest the image has now.
func TestUnraidStatusFixes(t *testing.T) {
	newD := "sha256:" + strings.Repeat("b", 64)
	oldD := "sha256:" + strings.Repeat("a", 64)
	otherD := "sha256:" + strings.Repeat("c", 64)
	raw := "@@file\n" + `{
    "ghcr.io/netbootxyz/netbootxyz:latest": {"local": "` + oldD + `", "remote": "` + newD + `", "status": "false"},
    "rclone/rclone:latest": {"local": "` + oldD + `", "remote": "` + otherD + `", "status": "false"},
    "postgres:17": {"local": "` + oldD + `", "remote": null, "status": "undef"}
}` + "\n@@digests\n" +
		"ghcr.io/netbootxyz/netbootxyz:latest|" + newD + "\n" +
		"rclone/rclone:latest|" + oldD + "\n" +
		"postgres:17|" + otherD + "\n" +
		"<none>:<none>|<none>\n"
	res := runUnraidFn(t, "statusFixes", map[string]any{"raw": raw})
	if got, _ := json.Marshal(res["changed"]); string(got) != `["ghcr.io/netbootxyz/netbootxyz:latest","postgres:17"]` {
		t.Fatalf("changed: %s", got)
	}
	var file map[string]map[string]any
	if err := json.Unmarshal([]byte(res["json"].(string)), &file); err != nil {
		t.Fatal(err)
	}
	if e := file["ghcr.io/netbootxyz/netbootxyz:latest"]; e["local"] != newD || e["status"] != "true" {
		t.Fatalf("netbootxyz: %v", e)
	}
	if e := file["rclone/rclone:latest"]; e["local"] != oldD || e["status"] != "false" {
		t.Fatalf("a real pending update must stay: %v", e)
	}
	if e := file["postgres:17"]; e["local"] != otherD || e["status"] != "undef" {
		t.Fatalf("postgres: %v", e)
	}
	if res := runUnraidFn(t, "statusFixes", map[string]any{"raw": "@@digests\nx:1|" + newD + "\n"}); res["json"] != "" {
		t.Fatalf("no status file: %v", res)
	}
}

func TestUnraidOverlapWarning(t *testing.T) {
	res := runUnraidFn(t, "driftFindings", map[string]any{"raw": "@@caau\ninstalled\n@@agents\nx.sh\n"})
	if !reflect.DeepEqual(res["warnings"], []any{"auto_update_overlap"}) {
		t.Fatalf("warnings %v", res["warnings"])
	}
	res = runUnraidFn(t, "driftFindings", map[string]any{"raw": "@@caau\ninstalled\n@@agents\nx.sh\n", "ignore": "ca.update.applications"})
	if len(res["warnings"].([]any)) != 0 {
		t.Fatalf("ignored overlap still warns: %v", res["warnings"])
	}
}

// <CHANGES> of a .plg the way Community Applications plugins write it.
func TestUnraidPlgChanges(t *testing.T) {
	plg := `<?xml version='1.0' standalone='yes'?>
<!DOCTYPE PLUGIN [
<!ENTITY name      "unassigned.devices">
<!ENTITY author    "dlandon">
<!ENTITY version   "2026.11.30">
<!ENTITY supportURL "https://forums.unraid.net/topic/92462-unassigned-devices/">
]>
<PLUGIN name="&name;" author="&author;" version="&version;" support="&supportURL;">
<CHANGES>
    ##&name;
    ###&version;
    - Fix: mount of disks with a &amp; in the label.
    - Add: <b>bold</b> ignored.
    ###2026.11.01
    - Older entry.
</CHANGES>
</PLUGIN>`
	res := runUnraidFn(t, "plgChanges", map[string]any{"text": plg})
	want := "##unassigned.devices\n###2026.11.30\n- Fix: mount of disks with a & in the label.\n- Add: <b>bold</b> ignored.\n###2026.11.01\n- Older entry."
	if res["text"] != want {
		t.Fatalf("text:\n%q\nwant\n%q", res["text"], want)
	}
	if res["url"] != "https://forums.unraid.net/topic/92462-unassigned-devices/" {
		t.Fatalf("url %v", res["url"])
	}
}
