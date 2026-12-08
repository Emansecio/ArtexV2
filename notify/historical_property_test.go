package notify

import (
	"strings"
	"testing"
	"testing/quick"
	"unicode/utf8"
)

// Property tests for historical bug fixes in notify:
// - b658591, 765c0e9: Credential mask bypass prevention on destination change & masked literal rejection
// - 9b88c55, ee383aa, 765c0e9: MaskedValue safety & config merge invariants

func TestProperty_PrepareConfigUpdateBlocksCredentialExfiltrationOnDestChange(t *testing.T) {
	stored := map[string]any{
		"webhook": "https://oapi.dingtalk.com/robot/send?access_token=OLD",
		"secret":  "SEC-super-secret-signing-key",
	}
	prop := func(newHost string) bool {
		newHost = strings.TrimSpace(newHost)
		if newHost == "" || strings.Contains(newHost, "oapi.dingtalk.com") {
			return true
		}
		newURL := "https://" + newHost + "/hook"
		// 1. Changing destination while omitting secret MUST be rejected.
		if _, err := PrepareConfigUpdate("dingtalk", stored, map[string]any{"webhook": newURL}); err == nil {
			return false
		}
		// 2. Changing destination while passing masked placeholder MUST be rejected.
		if _, err := PrepareConfigUpdate("dingtalk", stored, map[string]any{
			"webhook": newURL,
			"secret":  MaskedValue("SEC-super-secret-signing-key"),
		}); err == nil {
			return false
		}
		// 3. Keeping an unset optional destination empty ("") is NOT treated as a destination change (commit b658591).
		tgStored := map[string]any{"bot_token": "123456:ABCDEF-orig-token", "chat_id": "999"}
		if merged, err := PrepareConfigUpdate("telegram", tgStored, map[string]any{
			"base_url":  "",
			"bot_token": MaskedValue("123456:ABCDEF-orig-token"),
		}); err != nil || merged["bot_token"] != "123456:ABCDEF-orig-token" {
			return false
		}
		// 4. Changing destination WITH explicit new secret succeeds and never persists MaskedPrefix.
		merged, err := PrepareConfigUpdate("dingtalk", stored, map[string]any{
			"webhook": newURL,
			"secret":  "brand-new-secret",
		})
		if err != nil {
			return false
		}
		if s, _ := merged["secret"].(string); s != "brand-new-secret" || IsMasked(s) {
			return false
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatalf("commits b658591/765c0e9 property violated: %v", err)
	}
}

func TestProperty_MaskedValueNeverExposesFullSecret(t *testing.T) {
	prop := func(secret string) bool {
		if !utf8.ValidString(secret) {
			return true
		}
		m := MaskedValue(secret)
		if !IsMasked(m) {
			return false
		}
		if len(secret) > 6 && strings.Contains(m, secret) {
			return false
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatalf("MaskedValue property violated: %v", err)
	}
}

func FuzzNotifyPrepareConfigUpdate(f *testing.F) {
	f.Add("webhook", "https://evil.example/steal", MaskedPrefix+":…123456")
	f.Add("email", "attacker@evil.example", MaskedPrefix)
	f.Fuzz(func(t *testing.T, kind, dest, secret string) {
		stored := map[string]any{"url": "https://orig.example/hook", "secret": "orig-secret-value"}
		out, err := PrepareConfigUpdate(kind, stored, map[string]any{"url": dest, "secret": secret})
		if err == nil {
			for _, v := range out {
				if s, ok := v.(string); ok && IsMasked(s) {
					t.Fatalf("masked placeholder leaked into persisted config: %+v", out)
				}
			}
		}
	})
}
