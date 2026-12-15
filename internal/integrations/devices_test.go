package integrations

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestWLEDReleaseRepo(t *testing.T) {
	for _, c := range []struct{ set, repo, want string }{
		{"KrX3D/WLED", "unknown", "KrX3D/WLED"},
		{"", "Aircoookie/WLED", "Aircoookie/WLED"},
		{"", "unknown", "wled/WLED"},
		{"not a repo", "", "wled/WLED"},
	} {
		if got := runPure(t, "wled", "releaseRepo", map[string]any{"setting": c.set, "repo": c.repo})["repo"]; got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

func TestTasmotaParseFirmware(t *testing.T) {
	got := runPure(t, "tasmota", "parseFirmware", map[string]any{"version": "15.3.0(bitShake)", "otaUrl": "KEIN Update machen! sonst ist SML deaktiviert"})
	want := map[string]any{"version": "15.3.0", "variant": "bitShake", "otaOk": false}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	got = runPure(t, "tasmota", "parseFirmware", map[string]any{"version": "14.4.1(tasmota)", "otaUrl": "http://ota.tasmota.com/tasmota/release/tasmota.bin.gz"})
	if got["otaOk"] != true || got["version"] != "14.4.1" {
		t.Fatalf("got %v", got)
	}
}

func TestSLZBNewestCore(t *testing.T) {
	list := map[string]any{"fw": []map[string]any{{"ver": "v2.9.8", "dev": false}, {"ver": "v3.1.0", "dev": true}, {"ver": "v2.10.1", "dev": false}}}
	rel := runPure(t, "slzb", "newestCore", map[string]any{"list": list})["release"].(map[string]any)
	if rel["ver"] != "v2.10.1" {
		t.Fatalf("got %v", rel)
	}
}

func TestHBRFFirmwareComponent(t *testing.T) {
	si := map[string]any{"currentVersion": "1.4.2", "latestVersion": "1.4.3"}
	c := runPure(t, "hb-rf-eth", "firmwareComponent", map[string]any{"sysinfo": si})["component"].(map[string]any)
	if c["available"] != "1.4.3" || c["updatable"] != false {
		t.Fatalf("without login: %v", c)
	}
	up := map[string]any{"state": "available", "repo": "KrX3D/HB-RF-ETH", "latestVersion": "1.4.3", "installable": true}
	c = runPure(t, "hb-rf-eth", "firmwareComponent", map[string]any{"sysinfo": si, "update": up, "loggedIn": true})["component"].(map[string]any)
	if c["updatable"] != true || c["meta"].(map[string]any)["changelog"] != "https://github.com/KrX3D/HB-RF-ETH/releases/tag/v1.4.3" {
		t.Fatalf("with login: %v", c)
	}
	c = runPure(t, "hb-rf-eth", "firmwareComponent", map[string]any{"sysinfo": map[string]any{"currentVersion": "1.4.3", "latestVersion": "n/a"}})["component"].(map[string]any)
	if c["updateAvailable"] != false {
		t.Fatalf("n/a: %v", c)
	}
}

func TestDockerUnusedImages(t *testing.T) {
	res := runPure(t, "docker", "unusedImages", map[string]any{
		"images":     []map[string]any{{"Id": "sha256:a", "Containers": -1}, {"Id": "sha256:b", "Containers": -1}, {"Id": "sha256:c", "Containers": 1}},
		"containers": []map[string]any{{"ImageID": "sha256:b", "State": "exited"}},
	})
	imgs := res["images"].([]any)
	if len(imgs) != 1 || imgs[0].(map[string]any)["Id"] != "sha256:a" {
		t.Fatalf("got %v", imgs)
	}
}

func TestWindowsParseWuResult(t *testing.T) {
	out := "title=2026-12 Cumulative Update for Windows 10 Version 22H2 (KB5143583)\r\nkb=5143583\r\ndownload=2\r\nresult=2\r\nreboot=True\r\n"
	r := runPure(t, "windows", "parseWuResult", map[string]any{"out": out})["result"].(map[string]any)
	if r["ok"] != true || r["kb"] != "KB5143583" || r["reboot"] != true || r["text"] != "installed" {
		t.Fatalf("got %v", r)
	}
	r = runPure(t, "windows", "parseWuResult", map[string]any{"out": "title=X\nkb=1\ndownload=4\n"})["result"].(map[string]any)
	if r["ok"] != false || r["text"] != "no result (download failed)" {
		t.Fatalf("got %v", r)
	}
	r = runPure(t, "windows", "parseWuResult", map[string]any{"out": "result=gone"})["result"].(map[string]any)
	if r["ok"] != true {
		t.Fatalf("gone: %v", r)
	}
}

func TestTasmotaBitshake(t *testing.T) {
	if got := runPure(t, "tasmota", "parseSmrPage", `<script>window.SMR_VERSION = "1.5.5";</script>`); got["version"] != "1.5.5" {
		t.Fatalf("parseSmrPage = %v", got)
	}
	if got := runPure(t, "tasmota", "parseSmrPage", "<html>plain tasmota</html>"); got["version"] != "" {
		t.Fatalf("parseSmrPage without add-on = %v", got)
	}
	if got := runPure(t, "tasmota", "smrManifestVersion", map[string]any{"version": "v1.6.0", "tasmota": map[string]any{"version": "15.3.0"}}); got["version"] != "1.6.0" {
		t.Fatalf("smrManifestVersion = %v", got)
	}
}

func TestNanoKVM(t *testing.T) {
	ok := runPure(t, "nanokvm", "loginResult", map[string]any{"status": 200, "json": map[string]any{"code": 0, "data": map[string]any{"token": "abc"}},
		"setCookie": "nano-kvm-token=xyz; Path=/; HttpOnly"})
	if ok["cookie"] != "nano-kvm-token=xyz" {
		t.Fatalf("cookie from Set-Cookie: %v", ok)
	}
	ok = runPure(t, "nanokvm", "loginResult", map[string]any{"status": 200, "json": map[string]any{"code": 0, "data": map[string]any{"token": "abc"}}})
	if ok["cookie"] != "nano-kvm-token=abc" {
		t.Fatalf("cookie from token: %v", ok)
	}
	bad := runPure(t, "nanokvm", "loginResult", map[string]any{"status": 200, "json": map[string]any{"code": -2}})
	if e, _ := bad["error"].(string); e == "" || !strings.Contains(e, "wrong user name") {
		t.Fatalf("bad login: %v", bad)
	}
	c := runPure(t, "nanokvm", "appComponent", map[string]any{"current": "2.2.6", "latest": "2.3.0"})["component"].(map[string]any)
	if c["updateAvailable"] != true || c["available"] != "2.3.0" || c["meta"].(map[string]any)["changelog"] != "https://github.com/sipeed/NanoKVM/releases/tag/v2.3.0" {
		t.Fatalf("component: %v", c)
	}
	c = runPure(t, "nanokvm", "appComponent", map[string]any{"current": "2.3.0", "latest": "2.3.0"})["component"].(map[string]any)
	if c["updateAvailable"] != false {
		t.Fatalf("current: %v", c)
	}
}

func TestSynologyHelpers(t *testing.T) {
	cur := runPure(t, "synology", "parseDsmVersion", "DSM 7.1.1-42962 Update 9")
	if cur["text"] != "7.1.1-42962 Update 9" || fmt.Sprint(cur["minor"]) != "1" || fmt.Sprint(cur["update"]) != "9" {
		t.Fatalf("parseDsmVersion = %v", cur)
	}
	// Shape of findDownloadInfo for DS418j, major=7 minor=4 (2026-12-11, trimmed).
	info := map[string]any{"system": map[string]any{"detail": []any{map[string]any{"items": []any{map[string]any{
		"key": "DSM", "type": "DSM", "build_ver": "7.4.1", "build_num": "90080", "latest_nano": 2,
		"files": []any{map[string]any{"url": "https://global.synologydownload.com/download/DSM/release/7.4.1/90080/DSM_DS418j_90080.pat"}},
		"notes": []any{map[string]any{"label": "release_notes", "url": "/releaseNote/DSM?model=DS418j#7_4"}},
	}}}}}, "packages": map[string]any{"detail": []any{map[string]any{"items": []any{
		map[string]any{"package": "HyperBackup", "version": "4.1.2-3456", "dname": "Hyper Backup", "notes": []any{map[string]any{"label": "release_notes", "url": "/releaseNote/HyperBackup"}}},
		map[string]any{"package": "BetaThing", "version": "9.0", "beta": true},
	}}}}}
	rel := runPure(t, "synology", "dsmRelease", info)
	if rel["version"] != "7.4.1-90080 Update 2" || rel["pat"] == "" || rel["notes"] != "https://www.synology.com/en-global/releaseNote/DSM?model=DS418j#7_4" {
		t.Fatalf("dsmRelease = %v", rel)
	}
	if got := runPure(t, "synology", "dsmNewer", map[string]any{"installed": cur, "release": rel}); got["newer"] != true {
		t.Fatalf("dsmNewer = %v", got)
	}
	same := runPure(t, "synology", "parseDsmVersion", "7.4.1-90080 Update 2")
	if got := runPure(t, "synology", "dsmNewer", map[string]any{"installed": same, "release": rel}); got["newer"] != false {
		t.Fatalf("dsmNewer same = %v", got)
	}
	pk := runPure(t, "synology", "centerPackages", info)
	if hb, _ := pk["HyperBackup"].(map[string]any); hb == nil || hb["version"] != "4.1.2-3456" {
		t.Fatalf("centerPackages = %v", pk)
	}
	if _, ok := pk["BetaThing"]; ok {
		t.Fatal("beta package listed")
	}
}

// Synology storage: volumes become metric disks, drives SMART rows; anything not
// normal is a problem.
func TestSynologyStorageHealth(t *testing.T) {
	res := runPure(t, "synology", "storageHealth", map[string]any{
		"volumes": []any{map[string]any{"id": "volume_1", "vol_path": "/volume1", "status": "normal", "size": map[string]any{"total": "4000000000000", "used": "3000000000000"}}},
		"disks": []any{
			map[string]any{"id": "sda", "name": "Drive 1", "model": "WD40EFRX ", "status": "normal", "smart_status": "normal", "temp": 34},
			map[string]any{"id": "sdb", "name": "Drive 2", "model": "WD40EFRX", "status": "normal", "smart_status": "failing", "temp": 36, "exceed_bad_sector_thr": true},
		}})
	disks := res["disks"].([]any)
	if d := disks[0].(map[string]any); d["usedPct"] != float64(75) || d["mount"] != "/volume1" {
		t.Fatalf("disks %v", disks)
	}
	smart := res["smart"].([]any)
	if smart[0].(map[string]any)["healthy"] != true || smart[1].(map[string]any)["healthy"] != false || smart[0].(map[string]any)["model"] != "WD40EFRX" {
		t.Fatalf("smart %v", smart)
	}
	if p := res["problems"].([]any); len(p) != 1 || p[0] != "Drive 2: SMART failing, bad sectors" {
		t.Fatalf("problems %v", p)
	}
}

// WLED OTA picks only the exact .bin of the build WLED reports.
func TestWLEDPickAsset(t *testing.T) {
	assets := []any{
		map[string]any{"name": "WLED_0.15.1_ESP32.bin", "browser_download_url": "https://github.com/wled/WLED/releases/download/v0.15.1/WLED_0.15.1_ESP32.bin", "size": 1500000},
		map[string]any{"name": "WLED_0.15.1_ESP32_Ethernet.bin", "browser_download_url": "https://x/eth.bin"},
		map[string]any{"name": "WLED_0.15.1_ESP8266.bin.gz", "browser_download_url": "https://x/gz"},
	}
	a, _ := runPure(t, "wled", "pickAsset", map[string]any{"release": "ESP32", "version": "v0.15.1", "assets": assets})["asset"].(map[string]any)
	if a == nil || a["name"] != "WLED_0.15.1_ESP32.bin" {
		t.Fatalf("ESP32: %v", a)
	}
	for _, rel := range []string{"ESP8266", "", "ESP32_custom"} {
		if got := runPure(t, "wled", "pickAsset", map[string]any{"release": rel, "version": "0.15.1", "assets": assets})["asset"]; got != nil {
			t.Fatalf("%q: %v", rel, got)
		}
	}
}

func TestDockerCIJob(t *testing.T) {
	for name, want := range map[string]bool{
		"/GITEA-ACTIONS-TASK-2466-WORKFLOW-Build-Docker-image-JOB-web-0247f7": true,
		"FORGEJO-ACTIONS-TASK-12-WORKFLOW-ci-JOB-test":                        true,
		"gitea":                         false,
		"/my-gitea-actions-task-runner": false,
	} {
		if got := runPure(t, "docker", "ciJob", name)["ci"]; got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
