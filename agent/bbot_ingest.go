package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unsafe"
)

// Typed bbot ingestion (#124, audit F10b). bbot output.json is shaped by the
// target and by third parties writing about it: a DNS record, a page, a
// certificate or a FINDING description can carry text addressed to an AI. This
// parser reads only the typed fields of each event (type, scope_distance, host,
// url, port, and the module names as plain strings) and validates them. The
// free text (data, or data_json, which holds the FINDING description) is kept
// only as one Go-quoted inert string: it is never parsed, and never used for
// scope, routing or an action. Every other key is ignored.
//
// Routing follows the bbot skill: scope_distance == 0 is the only case whose
// typed host may feed insert_assets. Any other value, or a missing one, makes
// the event a third_party_intel item, which is never auto-scoped.

// bbotEvent is one event reduced to its typed, validated fields. A field that
// fails validation is left empty.
type bbotEvent struct {
	Type           string
	ScopeDistance  int
	Host           string
	URL            string
	Port           int
	Module         string
	ModuleSequence string
	Source         string // tool_output in scope, third_party_intel otherwise
	Quoted         string // the free text as an inert Go-quoted string; "" when absent
}

// bbotIngest is the result of parsing one output.json.
type bbotIngest struct {
	InScope   []bbotEvent // scope_distance == 0: the only events that may feed insert_assets
	Intel     []bbotEvent // any other scope_distance: third_party_intel, never auto-scoped
	Skipped   int         // lines that do not decode as an event
	OverCap   int         // parsed events dropped after reaching scanMaxItems
	Truncated bool        // true when OverCap > 0
}

// bbotRawEvent lists the only keys decoded; encoding/json drops every other key.
// The free text stays raw until it is quoted.
type bbotRawEvent struct {
	Type           string          `json:"type"`
	ScopeDistance  *int            `json:"scope_distance"`
	Host           string          `json:"host"`
	URL            string          `json:"url"`
	Port           int             `json:"port"`
	Module         string          `json:"module"`
	ModuleSequence string          `json:"module_sequence"`
	Data           json.RawMessage `json:"data"`
	DataJSON       json.RawMessage `json:"data_json"`
}

// isValidBbotToken matches ^[A-Za-z0-9_.>-]{1,128}$ without regexp overhead.
func isValidBbotToken(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '>' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func isValidBbotTokenBytes(b []byte) bool {
	if len(b) == 0 || len(b) > 128 {
		return false
	}
	for _, c := range b {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '>' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// isValidBbotHost matches ^[a-z0-9_.-]{1,253}$ without regexp overhead.
func isValidBbotHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// plainJSONStrChar marks printable ASCII bytes valid inside an unescaped JSON string.
var plainJSONStrChar = func() [256]byte {
	var t [256]byte
	for c := 0x20; c < 0x80; c++ {
		if c != '"' && c != '\\' {
			t[c] = 1
		}
	}
	return t
}()

// bbotLineParser reuses scratch state, interns repeated token strings across
// lines, and packs copied strings into contiguous slabs to eliminate per-line
// heap allocations.
type bbotLineParser struct {
	prevType      string
	prevModule    string
	prevModuleSeq string
	slab          []byte
	raw           bbotRawEvent
}

func (p *bbotLineParser) copyString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 4096 {
		return string(b)
	}
	if len(p.slab)+len(b) > cap(p.slab) {
		capSize := 32 << 10
		if len(b) > capSize {
			capSize = len(b)
		}
		p.slab = make([]byte, 0, capSize)
	}
	off := len(p.slab)
	p.slab = append(p.slab, b...)
	return unsafe.String(&p.slab[off], len(b))
}

func internBbotType(b []byte, prev *string) string {
	switch string(b) {
	case "DNS_NAME":
		return "DNS_NAME"
	case "IP_ADDRESS":
		return "IP_ADDRESS"
	case "OPEN_TCP_PORT":
		return "OPEN_TCP_PORT"
	case "URL":
		return "URL"
	case "FINDING":
		return "FINDING"
	case "HTTP_RESPONSE":
		return "HTTP_RESPONSE"
	case "TECHNOLOGY":
		return "TECHNOLOGY"
	case "VULNERABILITY":
		return "VULNERABILITY"
	case "STORAGE_BUCKET":
		return "STORAGE_BUCKET"
	case "EMAIL_ADDRESS":
		return "EMAIL_ADDRESS"
	case "ASN":
		return "ASN"
	case "PROTOCOL":
		return "PROTOCOL"
	case "RAW_DNS_RECORD":
		return "RAW_DNS_RECORD"
	}
	if !isValidBbotTokenBytes(b) {
		return ""
	}
	if *prev != "" && string(b) == *prev {
		return *prev
	}
	s := string(b)
	*prev = s
	return s
}

func internBbotToken(b []byte, prev *string) string {
	if !isValidBbotTokenBytes(b) {
		return ""
	}
	if *prev != "" && string(b) == *prev {
		return *prev
	}
	s := string(b)
	*prev = s
	return s
}

// parseLine parses one non-blank bbot JSONL line. Returns the typed event,
// whether it is in-scope (scope_distance == 0), and ok=true when valid JSON.
func (p *bbotLineParser) parseLine(line []byte) (bbotEvent, bool, bool) {
	if ev, inScope, ok := p.tryParseFast(line); ok {
		return ev, inScope, true
	}
	p.raw = bbotRawEvent{}
	if json.Unmarshal(line, &p.raw) != nil {
		return bbotEvent{}, false, false
	}
	ev := bbotTyped(p.raw)
	if p.raw.ScopeDistance != nil && *p.raw.ScopeDistance == 0 {
		ev.Source = factSourceToolOutput
		return ev, true, true
	}
	ev.Source = factSourceThirdPartyIntel
	return ev, false, true
}

func skipJSONWS(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

// scanPlainJSONString scans a JSON string containing only printable ASCII
// [0x20..0x7E] with no escape sequences. Returns inner slice bounds [start, end)
// and next index after the closing quote. Any escape, control char, or non-ASCII
// byte returns ok=false so the caller falls back to encoding/json.
func scanPlainJSONString(b []byte, i int) (start, end, next int, ok bool) {
	if i >= len(b) || b[i] != '"' {
		return 0, 0, i, false
	}
	i++
	start = i
	for i < len(b) && plainJSONStrChar[b[i]] != 0 {
		i++
	}
	if i < len(b) && b[i] == '"' {
		return start, i, i + 1, true
	}
	return 0, 0, i, false
}

// scanJSONInt scans a canonical RFC-8259 integer (rejecting leading zeros,
// fractions, exponents, and values that could overflow int).
func scanJSONInt(b []byte, i int) (val int, next int, ok bool) {
	if i >= len(b) {
		return 0, i, false
	}
	neg := false
	if b[i] == '-' {
		neg = true
		i++
		if i >= len(b) {
			return 0, i, false
		}
	}
	start := i
	if b[i] == '0' {
		i++
		if i < len(b) && b[i] >= '0' && b[i] <= '9' {
			return 0, i, false
		}
	} else if b[i] >= '1' && b[i] <= '9' {
		var u uint64
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			if i-start >= 18 {
				return 0, i, false
			}
			u = u*10 + uint64(b[i]-'0')
			i++
		}
		if neg {
			val = -int(u)
		} else {
			val = int(u)
		}
	} else {
		return 0, i, false
	}
	if i < len(b) && (b[i] == '.' || b[i] == 'e' || b[i] == 'E') {
		return 0, i, false
	}
	return val, i, true
}

// skipPlainJSONValue validates and skips simple RFC-8259 values (plain ASCII
// strings, canonical integers, booleans, null, and flat arrays thereof). Any
// nested object, float, escape sequence, or syntax anomaly returns ok=false.
func skipPlainJSONValue(b []byte, i, depth int) (int, bool) {
	i = skipJSONWS(b, i)
	if i >= len(b) {
		return i, false
	}
	switch b[i] {
	case '"':
		_, _, next, ok := scanPlainJSONString(b, i)
		return next, ok
	case '[':
		if depth >= 4 {
			return i, false
		}
		i = skipJSONWS(b, i+1)
		if i < len(b) && b[i] == ']' {
			return i + 1, true
		}
		for {
			var ok bool
			i, ok = skipPlainJSONValue(b, i, depth+1)
			if !ok {
				return i, false
			}
			i = skipJSONWS(b, i)
			if i >= len(b) {
				return i, false
			}
			if b[i] == ']' {
				return i + 1, true
			}
			if b[i] != ',' {
				return i, false
			}
			i++
		}
	case 't':
		if i+4 <= len(b) && b[i+1] == 'r' && b[i+2] == 'u' && b[i+3] == 'e' {
			return i + 4, true
		}
		return i, false
	case 'f':
		if i+5 <= len(b) && b[i+1] == 'a' && b[i+2] == 'l' && b[i+3] == 's' && b[i+4] == 'e' {
			return i + 5, true
		}
		return i, false
	case 'n':
		if i+4 <= len(b) && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
			return i + 4, true
		}
		return i, false
	default:
		if b[i] == '-' || (b[i] >= '0' && b[i] <= '9') {
			_, next, ok := scanJSONInt(b, i)
			return next, ok
		}
		return i, false
	}
}

func hasASCIIUpper(b []byte) bool {
	for _, c := range b {
		if c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}

// tryParseFast decodes the common flat ASCII JSON object emitted by bbot in a
// single zero-reflection pass. Any complex structure, escape, non-ASCII byte,
// uppercase known-key alias, or malformed syntax returns ok=false so parseLine
// delegates to encoding/json.Unmarshal with identical semantics.
func (p *bbotLineParser) tryParseFast(b []byte) (bbotEvent, bool, bool) {
	i := skipJSONWS(b, 0)
	if i >= len(b) || b[i] != '{' {
		return bbotEvent{}, false, false
	}
	i = skipJSONWS(b, i+1)

	var (
		typeSlice      []byte
		hostSlice      []byte
		urlSlice       []byte
		modSlice       []byte
		modSeqSlice    []byte
		dataQuoted     []byte // raw JSON string slice including quotes
		dataJSONQuoted []byte
		scopeDist      int
		hasScope       bool
		port           int
	)

	if i < len(b) && b[i] == '}' {
		i++
	} else {
		for {
			ks, ke, next, ok := scanPlainJSONString(b, i)
			if !ok {
				return bbotEvent{}, false, false
			}
			key := b[ks:ke]
			i = skipJSONWS(b, next)
			if i >= len(b) || b[i] != ':' {
				return bbotEvent{}, false, false
			}
			i = skipJSONWS(b, i+1)
			if i >= len(b) {
				return bbotEvent{}, false, false
			}

			switch string(key) {
			case "type":
				vs, ve, vn, vok := scanPlainJSONString(b, i)
				if !vok {
					return bbotEvent{}, false, false
				}
				typeSlice = b[vs:ve]
				i = vn
			case "scope_distance":
				if i+4 <= len(b) && b[i] == 'n' && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
					hasScope = false
					i += 4
				} else {
					v, vn, vok := scanJSONInt(b, i)
					if !vok {
						return bbotEvent{}, false, false
					}
					scopeDist = v
					hasScope = true
					i = vn
				}
			case "host":
				vs, ve, vn, vok := scanPlainJSONString(b, i)
				if !vok {
					return bbotEvent{}, false, false
				}
				hostSlice = b[vs:ve]
				i = vn
			case "url":
				vs, ve, vn, vok := scanPlainJSONString(b, i)
				if !vok {
					return bbotEvent{}, false, false
				}
				urlSlice = b[vs:ve]
				i = vn
			case "port":
				v, vn, vok := scanJSONInt(b, i)
				if !vok {
					return bbotEvent{}, false, false
				}
				port = v
				i = vn
			case "module":
				vs, ve, vn, vok := scanPlainJSONString(b, i)
				if !vok {
					return bbotEvent{}, false, false
				}
				modSlice = b[vs:ve]
				i = vn
			case "module_sequence":
				vs, ve, vn, vok := scanPlainJSONString(b, i)
				if !vok {
					return bbotEvent{}, false, false
				}
				modSeqSlice = b[vs:ve]
				i = vn
			case "data":
				if i+4 <= len(b) && b[i] == 'n' && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
					dataQuoted = nil
					i += 4
				} else {
					_, _, vn, vok := scanPlainJSONString(b, i)
					if !vok {
						return bbotEvent{}, false, false
					}
					dataQuoted = b[i:vn]
					i = vn
				}
			case "data_json":
				if i+4 <= len(b) && b[i] == 'n' && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
					dataJSONQuoted = nil
					i += 4
				} else {
					_, _, vn, vok := scanPlainJSONString(b, i)
					if !vok {
						return bbotEvent{}, false, false
					}
					dataJSONQuoted = b[i:vn]
					i = vn
				}
			default:
				// encoding/json matches struct tags case-insensitively; fall back
				// if an unknown key contains uppercase letters.
				if hasASCIIUpper(key) {
					return bbotEvent{}, false, false
				}
				vn, vok := skipPlainJSONValue(b, i, 0)
				if !vok {
					return bbotEvent{}, false, false
				}
				i = vn
			}

			i = skipJSONWS(b, i)
			if i >= len(b) {
				return bbotEvent{}, false, false
			}
			if b[i] == '}' {
				i++
				break
			}
			if b[i] != ',' {
				return bbotEvent{}, false, false
			}
			i = skipJSONWS(b, i+1)
		}
	}

	i = skipJSONWS(b, i)
	if i != len(b) {
		return bbotEvent{}, false, false
	}

	ev := bbotEvent{
		ScopeDistance: -1,
	}
	if len(typeSlice) > 0 {
		ev.Type = internBbotType(typeSlice, &p.prevType)
	}
	if len(modSlice) > 0 {
		ev.Module = internBbotToken(modSlice, &p.prevModule)
	}
	if len(modSeqSlice) > 0 {
		ev.ModuleSequence = internBbotToken(modSeqSlice, &p.prevModuleSeq)
	}
	if hasScope {
		ev.ScopeDistance = scopeDist
	}
	if len(dataQuoted) > 0 {
		ev.Quoted = p.copyString(dataQuoted)
	} else if len(dataJSONQuoted) > 0 {
		ev.Quoted = p.copyString(dataJSONQuoted)
	}
	if len(hostSlice) > 0 {
		ev.Host = validateBbotHost(p.copyString(hostSlice))
	}
	if port > 0 && port <= 65535 {
		ev.Port = port
	}
	if len(urlSlice) > 0 && ev.Host != "" {
		ev.URL = validateBbotURL(p.copyString(urlSlice), ev.Host)
	}
	if hasScope && scopeDist == 0 {
		ev.Source = factSourceToolOutput
		return ev, true, true
	}
	ev.Source = factSourceThirdPartyIntel
	return ev, false, true
}

func validateBbotHost(rawHost string) string {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawHost)), ".")
	if host == "" {
		return ""
	}
	if isValidBbotHost(host) || net.ParseIP(host) != nil {
		return host
	}
	return ""
}

func validateBbotURL(rawURL, host string) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil &&
		(u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Hostname(), host) {
		u.User = nil // credentials never reach an asset
		return u.String()
	}
	return ""
}

// parseBbotJSONL parses bbot JSONL output. Pure: it reads r and nothing else.
func parseBbotJSONL(r io.Reader) (bbotIngest, error) {
	var out bbotIngest
	var parser bbotLineParser
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			ev, inScope, ok := parser.parseLine(line)
			if !ok {
				out.Skipped++
			} else if inScope {
				out.InScope = append(out.InScope, ev)
			} else {
				out.Intel = append(out.Intel, ev)
			}
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

// bbotTyped validates the typed fields and quotes the free text.
func bbotTyped(raw bbotRawEvent) bbotEvent {
	ev := bbotEvent{
		Type:           bbotToken(raw.Type),
		ScopeDistance:  -1,
		Module:         bbotToken(raw.Module),
		ModuleSequence: bbotToken(raw.ModuleSequence),
		Quoted:         bbotQuote(raw.Data, raw.DataJSON),
	}
	if raw.ScopeDistance != nil {
		ev.ScopeDistance = *raw.ScopeDistance
	}
	if raw.Host != "" {
		ev.Host = validateBbotHost(raw.Host)
	}
	if raw.Port > 0 && raw.Port <= 65535 {
		ev.Port = raw.Port
	}
	if raw.URL != "" && ev.Host != "" {
		ev.URL = validateBbotURL(raw.URL, ev.Host)
	}
	return ev
}

func bbotToken(s string) string {
	if isValidBbotToken(s) {
		return s
	}
	return ""
}

// bbotQuote returns the free text as one Go-quoted string: a JSON string is
// unwrapped first, an object is kept as its compact JSON text. data wins over
// data_json.
func bbotQuote(data, dataJSON json.RawMessage) string {
	absent := func(m json.RawMessage) bool {
		t := bytes.TrimSpace(m)
		return len(t) == 0 || bytes.Equal(t, []byte("null"))
	}
	raw := data
	if absent(raw) {
		raw = dataJSON
	}
	if absent(raw) {
		return ""
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		if _, _, next, ok := scanPlainJSONString(trimmed, 0); ok && next == len(trimmed) {
			return string(trimmed)
		}
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strconv.Quote(s)
	}
	var buf bytes.Buffer
	_ = json.Compact(&buf, raw) // raw is valid JSON: the whole line decoded
	return strconv.Quote(buf.String())
}

// assetItems maps the in-scope events to insert_assets items, using only the
// typed host, port and url. Intel events are never read here.
func (in bbotIngest) assetItems() []assetInputItem {
	var items []assetInputItem
	for _, ev := range in.InScope {
		if ev.Host == "" {
			continue
		}
		ip := net.ParseIP(ev.Host) != nil
		switch {
		case ev.Type == "DNS_NAME" && !ip:
			items = append(items, assetInputItem{Type: "subdomain", Domain: ev.Host})
		case ev.Type == "IP_ADDRESS" && ip:
			items = append(items, assetInputItem{Type: "ip", IP: ev.Host})
		case ev.Type == "OPEN_TCP_PORT" && ev.Port > 0:
			item := assetInputItem{Type: "service", Port: ev.Port}
			if ip {
				item.IP = ev.Host
			} else {
				item.Domain = ev.Host
			}
			items = append(items, item)
		case ev.Type == "URL" && ev.URL != "":
			items = append(items, assetInputItem{Type: "service", URL: ev.URL})
		}
	}
	return items
}
