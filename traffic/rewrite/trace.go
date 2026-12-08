package rewrite

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const (
	OutcomeApplied = "applied"
	OutcomeSkipped = "skipped"
	OutcomeError   = "error"

	ReasonStream           = "not rewritten: stream"
	ReasonBinary           = "not rewritten: binary"
	ReasonBodyTooLarge     = "not rewritten: body too large"
	ReasonContentEncoding  = "not rewritten: content-encoding"
	ReasonNoBodyAllowed    = "not rewritten: no body allowed"
	ReasonConnectionHeader = "header named in Connection"

	ErrClassInvalidURL = "invalid_url"
	ErrClassExpansion  = "expansion_limit"
	ErrClassPanic      = "panic"
	ErrClassTransport  = "transport_error"

	SourceKindRule = "rule"
	SourceKindHook = "hook"
)

type TraceLine struct {
	Phase                                   Phase
	SourceKind, RuleSnapshot, Action, Field string // SourceKind: "rule"|"hook"; Field: "method"|"url"|"header:<Name>"|"body"|"status"
	Outcome, Reason, BeforeHash, AfterHash  string
	RuleID, HookID                          int64
	HookVersion                             int
	After                                   []byte
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Fingerprint returns the 128-bit keyed HMAC-SHA256 hex digest of b, or "" when key is empty.
func Fingerprint(key, b []byte) string {
	if len(key) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil)[:16])
}

func (s *Set) fingerprint(b []byte) string { return Fingerprint(s.traceKey, b) }

type snapshotAction struct {
	Type        string  `json:"type"`
	Name        string  `json:"name,omitempty"`
	Regex       string  `json:"regex,omitempty"`
	Value       *string `json:"value,omitempty"`
	Sensitive   bool    `json:"sensitive,omitempty"`
	ValueLen    int     `json:"value_len,omitempty"`
	ValueSHA256 string  `json:"value_sha256,omitempty"`
}

func ruleSnapshot(r Rule) string {
	actions := make([]snapshotAction, 0, len(r.Actions))
	for _, a := range r.Actions {
		sa := snapshotAction{Type: a.Type, Name: a.Name, Regex: a.Regex, Sensitive: a.Sensitive}
		switch {
		case a.Sensitive:
		case len(a.Value) > snapshotValueMax:
			sa.ValueLen, sa.ValueSHA256 = len(a.Value), sha256Hex([]byte(a.Value))
		default:
			v := a.Value
			sa.Value = &v
		}
		actions = append(actions, sa)
	}
	out, _ := json.Marshal(struct {
		ID       int64            `json:"id"`
		Name     string           `json:"name"`
		Phase    Phase            `json:"phase"`
		Priority int              `json:"priority"`
		Matchers Matchers         `json:"matchers"`
		Actions  []snapshotAction `json:"actions"`
	}{r.ID, r.Name, r.Phase, r.Priority, r.Matchers, actions})
	return string(out)
}
