package integrations

import (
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
