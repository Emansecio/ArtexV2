package analyzer

import (
	"bytes"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const maxReplayAnomalyBodyBytes = 128 * 1024

var replayInjectionErrorPats = []struct {
	family string
	needle string
}{
	{"ssti", "jinja2.exceptions"},
	{"ssti", "freemarker.core"},
	{"ssti", "twig_error"},
	{"ssti", "velocityexception"},
	{"ssti", "templatenotfound"},
	{"nosql", "mongoerror"},
	{"nosql", "cast to objectid failed"},
	{"nosql", "mongoservererror"},
	{"ldap", "invalid dn syntax"},
	{"ldap", "ldap_search"},
	{"ldap", "javax.naming.namingexception"},
	{"deserialization", "java.io.invalidclassexception"},
	{"deserialization", "unserialize():"},
	{"deserialization", "pickle.unpicklingerror"},
	{"deserialization", "objectinputstream"},
}

// AnalyzeReplayAnomalies inspects active replay responses (any HTTP status) for
// backend stack traces, SSTI/NoSQL/LDAP/deserialization error leaks, and
// unexpected session cookies or JWTs issued in response to probes.
func AnalyzeReplayAnomalies(ex traffic.ObservedExchange) (Result, bool) {
	if !ex.IsReplay || ex.Host == "" {
		return Result{}, false
	}
	rawPath := "/"
	if u, err := url.Parse(ex.URL); err == nil && u.EscapedPath() != "" {
		rawPath = u.EscapedPath()
	}
	tmplPath := db.TemplatePath(rawPath)
	body := decodeLimitedBody(ex.RespBody, ex.RespHeader.Get("Content-Encoding"), maxReplayAnomalyBodyBytes)
	var sigs []Signal
	if len(body) > 0 {
		low := strings.ToLower(string(body))
		for _, st := range stackTracePats {
			if bytes.Contains(body, st.pat) {
				sigs = append(sigs, newSignal(ex, tmplPath, "replay_backend_stacktrace", "error_leak", SeverityHigh,
					"Active replay triggered backend stack trace ("+st.title+")",
					"Probe response leaked an unhandled "+st.title+" stack trace on HTTP "+strings.TrimSpace(statusText(ex.Status))+".",
					st.rule, map[string]any{"stack": st.rule, "status": ex.Status}))
				break
			}
		}
		for _, pat := range replayInjectionErrorPats {
			if strings.Contains(low, pat.needle) {
				sigs = append(sigs, newSignal(ex, tmplPath, "replay_injection_error_leak", "injection_signal", SeverityHigh,
					"Active replay triggered "+pat.family+" error signature",
					"Probe response contained "+pat.family+" backend error marker ("+pat.needle+").",
					pat.needle, map[string]any{"family": pat.family, "marker": pat.needle, "status": ex.Status}))
				break
			}
		}
	}
	if ex.RespHeader != nil {
		for _, sc := range ex.RespHeader.Values("Set-Cookie") {
			lowSC := strings.ToLower(sc)
			if strings.Contains(lowSC, "session") || strings.Contains(lowSC, "auth") || strings.Contains(lowSC, "token") || strings.Contains(lowSC, "jwt") {
				cookiePair := strings.TrimSpace(strings.Split(sc, ";")[0])
				cookieName, _, _ := strings.Cut(cookiePair, "=")
				cookieName = strings.TrimSpace(cookieName)
				if cookieName == "" {
					cookieName = "cookie"
				}
				sigs = append(sigs, newSignal(ex, tmplPath, "replay_unexpected_token_issued", "auth_surface", SeverityMedium,
					"Active replay response issued a session/auth cookie",
					"Probe response included a Set-Cookie header with session/auth semantics; verify whether authentication or privilege state changed.",
					cookieName+"=<redacted>", map[string]any{"status": ex.Status, "cookie": cookieName}))
				break
			}
		}
	}
	if len(sigs) == 0 {
		return Result{}, false
	}
	return Result{
		TaskID:     ex.TaskID,
		Host:       ex.Host,
		ExchangeID: ex.ID,
		Signals:    sigs,
	}, true
}

func statusText(code int) string {
	if code <= 0 {
		return "0"
	}
	return strings.TrimSpace(string([]byte{
		byte('0' + (code/100)%10),
		byte('0' + (code/10)%10),
		byte('0' + code%10),
	}))
}
