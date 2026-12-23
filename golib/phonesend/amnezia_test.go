package phonesend

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAmneziaUpload(t *testing.T) {
	_, ev, info, c := startTest(t, 60)
	withLines := func(lines string) string {
		return strings.Replace(validConf(t), "[Interface]\n", "[Interface]\n"+lines+"\n", 1)
	}
	good := withLines("Jc = 4\nJmin = 40\nJmax = 70\nS1 = 20\nH1 = 1000-2000\nI1 = <b 0xc0ff><r 16>")
	if code, j := postJSON(t, c, info.URL, map[string]string{"country": "IN", "file": good}); code != http.StatusAccepted || ev.count() != 1 {
		t.Fatalf("%d %v", code, j)
	}
	code, j := postJSON(t, c, info.URL, map[string]string{"country": "IN", "file": withLines("Jc = 4567")})
	msg, _ := j["message"].(string)
	if code != http.StatusUnprocessableEntity || !strings.Contains(msg, "line 2 (jc)") || strings.Contains(msg, "4567") || ev.count() != 1 {
		t.Fatalf("%d %v", code, j)
	}
}

// A TV can hold a config whose AmneziaWG settings are refused at import now
// but were ignored when it was stored. Backing up and restoring still work.
func TestBackupKeepsOldAmneziaConfig(t *testing.T) {
	old := strings.Replace(validConf(t), "[Interface]\n", "[Interface]\nJc = 4567\n", 1)
	b, _ := json.Marshal(Backup{Format: BackupFormat, Version: BackupVersion, Created: "2026-12-11T10:00:00Z", AppVer: "0.20.0",
		Countries: map[string][]string{"IN": {old}}})
	if _, _, err := checkBackup(b); err != nil {
		t.Fatal(err)
	}
}
