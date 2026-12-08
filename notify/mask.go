package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// MaskedPrefix marks masked credential readbacks; submitting a masked value on
// update preserves the stored credential.
const MaskedPrefix = "__masked__"

// MaskedValue returns MaskedPrefix, appending the last 6 chars as a hint when len > 6.
func MaskedValue(secret string) string {
	if len(secret) <= 6 {
		return MaskedPrefix
	}
	return MaskedPrefix + ":…" + secret[len(secret)-6:]
}

// IsMasked reports whether v carries MaskedPrefix.
func IsMasked(v string) bool { return strings.HasPrefix(v, MaskedPrefix) }

// MaskConfig returns a copy of cfg with the channel's SecretKeys masked.
// Unknown kinds return an empty map so raw credentials are never echoed.
func MaskConfig(kind string, cfg map[string]any) map[string]any {
	channel, ok := Get(kind)
	if !ok {
		return map[string]any{}
	}
	secrets := channel.SecretKeys()
	out := make(map[string]any, len(cfg))
	for k, v := range cfg {
		if !slices.Contains(secrets, k) {
			out[k] = v
		} else if s, ok := v.(string); ok {
			out[k] = MaskedValue(s)
		} else {
			out[k] = MaskedPrefix
		}
	}
	return out
}

// ErrDestinationChangedWithoutCredentials is returned when a destination key
// changes without explicitly re-supplying or clearing every credential key.
type ErrDestinationChangedWithoutCredentials struct {
	Changed []string
	Missing []string
}

func (e *ErrDestinationChangedWithoutCredentials) Error() string {
	return "destination address (" + strings.Join(e.Changed, ", ") + ") has changed; please also re-fill the credential fields (" +
		strings.Join(e.Missing, ", ") + "): enter a new value, or explicitly leave it empty to indicate the credential is no longer needed. " +
		"The original credential is only valid for the old address; continuing to use it amounts to handing it to the new address."
}

// PrepareConfigUpdate merges incoming onto stored while enforcing that changing
// any DestinationKey requires explicitly providing or clearing every SecretKey
// (preventing stored credentials from being redirected to an attacker host).
func PrepareConfigUpdate(kind string, stored, incoming map[string]any) (map[string]any, error) {
	channel, ok := Get(kind)
	if !ok {
		return nil, fmt.Errorf("channel kind %q is not registered", kind)
	}
	secrets := channel.SecretKeys()
	if err := rejectMaskedInContainers(incoming, secrets); err != nil {
		return nil, err
	}

	var changed []string
	for _, key := range channel.DestinationKeys() {
		raw, present := incoming[key]
		if !present {
			continue
		}
		if s, ok := raw.(string); ok && IsMasked(s) {
			continue
		}
		if !sameConfigValue(raw, stored[key]) {
			changed = append(changed, key)
		}
	}
	if len(changed) == 0 {
		return MergeConfig(stored, incoming), nil
	}

	var missing []string
	for _, key := range secrets {
		raw, present := incoming[key]
		if !present {
			missing = append(missing, key)
		} else if s, ok := raw.(string); ok && IsMasked(s) {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		return nil, &ErrDestinationChangedWithoutCredentials{Changed: changed, Missing: missing}
	}
	return MergeConfig(stored, incoming), nil
}

// rejectMaskedInContainers rejects MaskedPrefix embedded inside non-string secret values.
func rejectMaskedInContainers(incoming map[string]any, secretKeys []string) error {
	for _, key := range secretKeys {
		raw, present := incoming[key]
		if !present {
			continue
		}
		if _, isStr := raw.(string); isStr {
			continue
		}
		if encoded, err := json.Marshal(raw); err == nil && strings.Contains(string(encoded), MaskedPrefix) {
			return fmt.Errorf("field %s contains the masking marker %q: this field can only be left empty as a whole to keep the original, or submitted as a whole with a new value; embedding a masking placeholder inside a structure is not allowed",
				key, MaskedPrefix)
		}
	}
	return nil
}

func sameConfigValue(a, b any) bool {
	if isBlankConfigValue(a) && isBlankConfigValue(b) {
		return true
	}
	ra, errA := json.Marshal(a)
	rb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ra) == string(rb)
}

func isBlankConfigValue(v any) bool {
	if v == nil {
		return true
	}
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) == ""
}

// MergeConfig applies incoming onto stored: masked strings keep stored, blank
// strings delete the key, absent keys keep stored, and other values overwrite.
func MergeConfig(stored, incoming map[string]any) map[string]any {
	out := make(map[string]any, len(stored)+len(incoming))
	for k, v := range stored {
		out[k] = v
	}
	for k, v := range incoming {
		if s, ok := v.(string); ok {
			if IsMasked(s) {
				continue
			}
			if strings.TrimSpace(s) == "" {
				delete(out, k)
				continue
			}
			out[k] = s
			continue
		}
		out[k] = v
	}
	return out
}
