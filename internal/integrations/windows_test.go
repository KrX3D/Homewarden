package integrations

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// quser output, English and German, with a disconnected session (no SESSIONNAME).
func TestWindowsParseQuser(t *testing.T) {
	out := " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n" +
		">krx                   console             1  Active      none   12/15/2026 08:01\r\n" +
		" guest                                     2  Disc     2+03:10  12/13/2026 10:00\r\n" +
		" kid                   rdp-tcp#3           3  Aktiv       1:05  15.12.2026 09:00\r\n"
	res := runPure(t, "windows", "parseQuser", map[string]any{"out": out})
	b, _ := json.Marshal(res["sessions"])
	want := `[{"active":true,"idleMin":0,"user":"krx"},{"active":false,"idleMin":3070,"user":"guest"},{"active":true,"idleMin":65,"user":"kid"}]`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
}

func TestWindowsBusyUser(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	quser := func(out string, code int) func(string, bool) (string, int) {
		return func(cmd string, _ bool) (string, int) {
			if !strings.HasPrefix(cmd, "quser") {
				t.Fatalf("unexpected command %q", cmd)
			}
			return out, code
		}
	}
	idle := " USERNAME  SESSIONNAME  ID  STATE   IDLE TIME  LOGON TIME\n krx  console  1  Active  40  12/15/2026 08:01\n"
	for _, tc := range []struct {
		mode, out string
		code      int
		busy      bool
	}{
		{"active", idle, 0, false},
		{"loggedIn", idle, 0, true},
		{"active", strings.Replace(idle, " 40 ", " 3 ", 1), 0, true},
		{"loggedIn", "No User exists for *\n", 1, false},
	} {
		out, err := runFnExec(t, "windows", srv, map[string]any{"busyUser": tc.mode}, quser(tc.out, tc.code), "busy")
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			Busy   bool
			Reason string
		}
		json.Unmarshal(out, &r)
		if r.Busy != tc.busy {
			t.Fatalf("%s %q: busy=%v (%s)", tc.mode, tc.out, r.Busy, r.Reason)
		}
	}
}

// The restart runs only when picked, after the other updates, with a delay.
func TestWindowsRebootAction(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	var cmds []string
	exec := func(cmd string, _ bool) (string, int) { cmds = append(cmds, cmd); return "", 0 }
	if _, err := runFnExec(t, "windows", srv, map[string]any{}, exec, "update", []string{"reboot"}); err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 || !strings.HasPrefix(cmds[0], "shutdown.exe /r /t 60") {
		t.Fatalf("commands %q", cmds)
	}
}
