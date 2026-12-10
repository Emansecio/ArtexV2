package agent

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
)

const (
	scanNotableMax = 20
	scanMaxItems   = 50000
)

type scanIngest struct {
	Events, Ports, Skipped, Oversized, OverCap int
	Truncated                                  bool
	hosts, urls                                map[string]bool
	Assets                                     []assetInputItem
	Facts                                      []factItem
	Notable                                    map[string][]string
}

func newScanIngest() *scanIngest {
	return &scanIngest{hosts: map[string]bool{}, urls: map[string]bool{}, Notable: map[string][]string{}}
}

func (s *scanIngest) note(kind, item string) {
	if len(s.Notable[kind]) < scanNotableMax {
		s.Notable[kind] = append(s.Notable[kind], item)
	}
}

func (s *scanIngest) full() bool {
	if len(s.Assets)+len(s.Facts) < scanMaxItems {
		return false
	}
	s.OverCap++
	s.Truncated = true
	return true
}

func (s *scanIngest) fact(summary string, detail any) {
	b, _ := json.Marshal(detail)
	s.Facts = append(s.Facts, factItem{Summary: summary, Detail: strconv.Quote(string(b)), Source: factSourceToolOutput})
}

func scanHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if isValidBbotHost(h) {
		return h
	}
	return ""
}

func scanURL(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", ""
	}
	h := scanHost(u.Hostname())
	if h == "" {
		return "", ""
	}
	u.User = nil
	return u.String(), h
}

func stripUserinfo(raw string) string {
	start := 0
	if i := strings.Index(raw, "//"); i == 0 || i > 0 && raw[i-1] == ':' && !strings.ContainsAny(raw[:i-1], "/?#@") {
		start = i + 2
	} else if strings.ContainsAny(raw, "/?#") {
		return raw
	}
	auth := raw[start:]
	if j := strings.IndexAny(auth, "/?#"); j >= 0 {
		auth = auth[:j]
	}
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		return raw[:start] + raw[start+at+1:]
	}
	return raw
}

func scanHostOf(s string) string {
	if _, h := scanURL(s); h != "" {
		return h
	}
	if h, _, err := net.SplitHostPort(strings.TrimSpace(s)); err == nil {
		return scanHost(h)
	}
	return scanHost(s)
}

type nmapHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addrs []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Names []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"hostnames>hostname"`
	Ports []struct {
		Proto string `xml:"protocol,attr"`
		ID    string `xml:"portid,attr"`
		State struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Svc struct {
			Name    string   `xml:"name,attr"`
			Product string   `xml:"product,attr"`
			Version string   `xml:"version,attr"`
			Tunnel  string   `xml:"tunnel,attr"`
			CPE     []string `xml:"cpe"`
		} `xml:"service"`
	} `xml:"ports>port"`
	OS []struct {
		Name     string `xml:"name,attr"`
		Accuracy string `xml:"accuracy,attr"`
	} `xml:"os>osmatch"`
}

func readNmapXML(r io.Reader, s *scanIngest) error {
	dec := xml.NewDecoder(r)
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !root {
				return errors.New("no nmaprun element")
			}
			return nil
		}
		if err == nil {
			se, ok := tok.(xml.StartElement)
			root = root || (ok && se.Name.Local == "nmaprun")
			if !ok || se.Name.Local != "host" {
				continue
			}
			var h nmapHost
			if err = dec.DecodeElement(&h, &se); err == nil {
				s.Events++
				s.addNmapHost(h)
				continue
			}
		}
		if s.Events == 0 {
			return err
		}
		s.Truncated = true
		return nil
	}
}

func nmapWebScheme(name, tunnel string) string {
	switch name {
	case "http", "http-alt", "http-proxy":
		if tunnel == "ssl" {
			return "https"
		}
		return "http"
	case "https", "https-alt":
		return "https"
	}
	return ""
}

func (s *scanIngest) addNmapHost(h nmapHost) {
	if h.Status.State != "up" || s.full() {
		return
	}
	ip := ""
	for _, a := range h.Addrs {
		if ip == "" && (a.Type == "ipv4" || a.Type == "ipv6") && net.ParseIP(a.Addr) != nil {
			ip = scanHost(a.Addr)
		}
	}
	if ip == "" {
		s.Skipped++
		return
	}
	s.hosts[ip] = true
	detail := map[string]any{"ip": ip, "hostnames": h.Names, "os": h.OS}
	var bound []string
	for _, n := range h.Names {
		if hn := scanHost(n.Name); n.Type == "user" && hn != "" && net.ParseIP(hn) == nil {
			bound = append(bound, hn)
		}
	}
	var open []db.PortService
	var list []string
	var ports []map[string]any
	for _, p := range h.Ports {
		port, err := strconv.Atoi(p.ID)
		if err != nil || port <= 0 || port > 65535 || p.State.State != "open" || (p.Proto != "tcp" && p.Proto != "udp" && p.Proto != "sctp") {
			continue
		}
		name := bbotToken(p.Svc.Name)
		if name == "" {
			name = "unknown"
		}
		s.Ports++
		pp := fmt.Sprintf("%d/%s", port, p.Proto)
		list = append(list, pp)
		open = append(open, db.PortService{Port: port, Service: name})
		ports = append(ports, map[string]any{"port": pp, "service": p.Svc.Name, "product": p.Svc.Product,
			"version": p.Svc.Version, "tunnel": p.Svc.Tunnel, "cpe": p.Svc.CPE})
		s.note("ports", ip+" "+pp+" "+name)
		if scheme := nmapWebScheme(name, p.Svc.Tunnel); scheme != "" && p.Proto == "tcp" {
			u := scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(port))
			s.urls[u] = true
			s.note("urls", u)
			s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u, IP: ip})
		} else {
			s.Assets = append(s.Assets, assetInputItem{Type: "service", IP: ip, Port: port, ServiceName: name})
		}
	}
	s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: ip, BoundDomains: bound, OpenPorts: open})
	s.note("hosts", fmt.Sprintf("%s (%d open ports)", ip, len(list)))
	shown := list[:min(len(list), 50)]
	summary := fmt.Sprintf("nmap: host %s has %d open ports: %s", ip, len(list), strings.Join(shown, ", "))
	if len(list) > len(shown) {
		summary += fmt.Sprintf(" and %d more", len(list)-len(shown))
	}
	detail["ports"] = ports
	s.fact(summary, detail)
}

var jsonLineReaderPool = sync.Pool{New: func() any { return bufio.NewReaderSize(nil, bbotMaxLineBytes) }}

func hasNonSpaceByte(b []byte) bool {
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return true
		}
	}
	return false
}

func readJSONLines(r io.Reader, fn func(line []byte)) (int, error) {
	oversized := 0
	br := jsonLineReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	defer func() {
		br.Reset(nil)
		jsonLineReaderPool.Put(br)
	}()
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			oversized++
			line = nil
		}
		if len(line) > 0 && (line[0] == '{' || hasNonSpaceByte(line)) {
			fn(line)
		}
		if errors.Is(err, io.EOF) {
			return oversized, nil
		}
		if err != nil {
			return oversized, err
		}
	}
}

type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
	Host        string   `json:"host"`
	MatchedAt   string   `json:"matched-at"`
	MatcherName string   `json:"matcher-name"`
	Extracted   []string `json:"extracted-results"`
}

func (s *scanIngest) addNuclei(line []byte) {
	var r nucleiResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	host := scanHostOf(r.Host)
	if host == "" {
		host = scanHostOf(r.MatchedAt)
	}
	tid := bbotToken(r.TemplateID)
	if tid == "" || host == "" {
		s.Skipped++
		return
	}
	sev := strings.ToLower(r.Info.Severity)
	switch sev {
	case "info", "low", "medium", "high", "critical":
	default:
		sev = "unknown"
	}
	s.Events++
	s.hosts[host] = true
	if u, _ := scanURL(r.MatchedAt); u != "" {
		s.urls[u] = true
	}
	switch u, _ := scanURL(r.Host); {
	case u != "":
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	case net.ParseIP(host) != nil:
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: host})
	default:
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	}
	s.note("results", tid+" ("+sev+") on "+host)
	s.fact(fmt.Sprintf("nuclei: template %s (severity %s) matched on %s; unverified scanner result", tid, sev, host),
		map[string]any{"name": r.Info.Name, "host": stripUserinfo(r.Host), "matched_at": stripUserinfo(r.MatchedAt),
			"matcher_name": r.MatcherName, "extracted_results": r.Extracted})
}

type httpxResult struct {
	URL           string          `json:"url"`
	StatusCode    int             `json:"status_code"`
	Title         string          `json:"title"`
	Tech          []string        `json:"tech"`
	Webserver     string          `json:"webserver"`
	ContentLength int64           `json:"content_length"`
	Host          string          `json:"host"`
	IP            string          `json:"ip"`
	TLS           json.RawMessage `json:"tls"`
}

func (s *scanIngest) addHttpx(line []byte) {
	var r httpxResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	u, host := scanURL(r.URL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host], s.urls[u] = true, true
	item := assetInputItem{Type: "service", URL: u, PageTitle: r.Title, Technologies: r.Tech}
	for _, c := range []string{r.IP, r.Host} {
		if ip := net.ParseIP(strings.TrimSpace(c)); ip != nil {
			item.IP = ip.String()
			break
		}
	}
	if r.StatusCode > 0 {
		item.StatusCode = &r.StatusCode
	}
	if r.ContentLength > 0 {
		item.ContentLength = &r.ContentLength
	}
	s.Assets = append(s.Assets, item)
	s.note("urls", fmt.Sprintf("%s %d", u, r.StatusCode))
	s.fact(fmt.Sprintf("httpx: %s responded with status %d", u, r.StatusCode),
		map[string]any{"title": r.Title, "tech": r.Tech, "webserver": r.Webserver, "content_length": r.ContentLength,
			"host": stripUserinfo(r.Host), "ip": r.IP, "tls": r.TLS})
}

type ffufResult struct {
	Input    json.RawMessage `json:"input"`
	Status   int             `json:"status"`
	Length   int64           `json:"length"`
	Words    int             `json:"words"`
	Lines    int             `json:"lines"`
	URL      string          `json:"url"`
	Redirect string          `json:"redirectlocation"`
}

func readFfufJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	err := func() error {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key != "results" {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
				continue
			}
			if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
				return errors.New("results is not an array")
			}
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return err
				}
				s.addFfuf(raw)
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}()
	if err != nil {
		s.Truncated = true
	}
	return nil
}

func (s *scanIngest) addKatana(line []byte) {
	if s.full() {
		return
	}
	var r struct {
		Endpoint string `json:"endpoint"`
		Request  struct {
			Endpoint string `json:"endpoint"`
			Method   string `json:"method"`
		} `json:"request"`
	}
	rawURL := ""
	method := "GET"
	if json.Unmarshal(line, &r) == nil {
		rawURL = r.Request.Endpoint
		if rawURL == "" {
			rawURL = r.Endpoint
		}
		if r.Request.Method != "" {
			method = r.Request.Method
		}
	} else {
		rawURL = strings.TrimSpace(string(line))
	}
	u, host := scanURL(rawURL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host], s.urls[u] = true, true
	s.Assets = append(s.Assets, assetInputItem{Type: "endpoint", URL: u, Method: method})
	s.note("urls", u)
	s.fact(fmt.Sprintf("katana: discovered %s %s", method, u), map[string]any{"url": u, "method": method})
}

func (s *scanIngest) addNaabu(line []byte) {
	if s.full() {
		return
	}
	var r struct {
		Host string `json:"host"`
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}
	if json.Unmarshal(line, &r) != nil || r.Port <= 0 || r.Port > 65535 {
		s.Skipped++
		return
	}
	host := scanHost(stripUserinfo(strings.TrimSpace(r.Host)))
	ipStr := ""
	if rawIP := strings.TrimSpace(r.IP); rawIP != "" {
		if ip := net.ParseIP(rawIP); ip != nil {
			ipStr = ip.String()
		}
	}
	if ipStr == "" && host != "" {
		if ip := net.ParseIP(host); ip != nil {
			ipStr = ip.String()
			host = ""
		}
	}
	if host == "" && ipStr == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.Ports++
	key := host
	if key == "" {
		key = ipStr
	}
	s.hosts[key] = true
	s.Assets = append(s.Assets, assetInputItem{Type: "service", Domain: host, IP: ipStr, Port: r.Port, ServiceName: "unknown"})
	s.note("ports", fmt.Sprintf("%s port %d", key, r.Port))
	s.fact(fmt.Sprintf("naabu: open TCP port %s port %d", key, r.Port), map[string]any{"host": host, "ip": ipStr, "port": r.Port})
}

func (s *scanIngest) addDalfox(line []byte) {
	if s.full() {
		return
	}
	var r struct {
		Type   string `json:"type"`
		Data   string `json:"data"`
		PoC    string `json:"poc"`
		Param  string `json:"param"`
		Method string `json:"method"`
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	rawURL := r.Data
	if rawURL == "" {
		rawURL = r.PoC
	}
	u, host := scanURL(rawURL)
	if u == "" {
		s.Skipped++
		return
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = "GET"
	}
	s.Events++
	s.hosts[host], s.urls[u] = true, true
	s.Assets = append(s.Assets, assetInputItem{Type: "endpoint", URL: u, Method: method})
	s.note("dalfox", fmt.Sprintf("%s param=%s (%s)", u, r.Param, r.Type))
	s.fact(fmt.Sprintf("dalfox: candidate XSS signal on %s (param=%s, type=%s)", u, r.Param, r.Type),
		map[string]any{"url": u, "param": r.Param, "type": r.Type, "method": method})
}

func (s *scanIngest) addTlsx(line []byte) {
	if s.full() {
		return
	}
	var r struct {
		Host      string   `json:"host"`
		Port      string   `json:"port"`
		SubjectCN string   `json:"subject_cn"`
		SubjectAN []string `json:"subject_an"`
	}
	if json.Unmarshal(line, &r) != nil || strings.TrimSpace(r.Host) == "" {
		s.Skipped++
		return
	}
	host := scanHost(stripUserinfo(strings.TrimSpace(r.Host)))
	if host == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	if net.ParseIP(host) != nil {
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: host})
	} else {
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	}
	for _, san := range r.SubjectAN {
		if s.full() {
			break
		}
		clean := scanHost(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(san)), "*."))
		if clean != "" && net.ParseIP(clean) == nil && !s.hosts[clean] {
			s.hosts[clean] = true
			s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: clean})
		}
	}
	s.note("tlsx", fmt.Sprintf("%s cn=%s sans=%d", host, r.SubjectCN, len(r.SubjectAN)))
	s.fact(fmt.Sprintf("tlsx: certificate on %s (cn=%s, sans=%d)", host, r.SubjectCN, len(r.SubjectAN)),
		map[string]any{"host": host, "port": r.Port, "subject_cn": r.SubjectCN, "subject_an": r.SubjectAN})
}

func (s *scanIngest) addDnsx(line []byte) {
	if s.full() {
		return
	}
	var r struct {
		Host  string   `json:"host"`
		A     []string `json:"a"`
		AAAA  []string `json:"aaaa"`
		CNAME []string `json:"cname"`
	}
	if json.Unmarshal(line, &r) != nil || strings.TrimSpace(r.Host) == "" {
		s.Skipped++
		return
	}
	host := scanHost(stripUserinfo(strings.TrimSpace(r.Host)))
	if host == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	if net.ParseIP(host) == nil {
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	}
	for _, ipStr := range append(append([]string(nil), r.A...), r.AAAA...) {
		if s.full() {
			break
		}
		if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
			s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: ip.String()})
		}
	}
	s.note("dnsx", fmt.Sprintf("%s -> %v", host, r.A))
	s.fact(fmt.Sprintf("dnsx: resolved %s", host), map[string]any{"host": host, "a": r.A, "aaaa": r.AAAA, "cname": r.CNAME})
}

func (s *scanIngest) addSubfinder(line []byte) {
	if s.full() {
		return
	}
	var r struct {
		Host string `json:"host"`
	}
	host := ""
	if json.Unmarshal(line, &r) == nil && r.Host != "" {
		host = r.Host
	} else {
		host = strings.TrimSpace(string(line))
	}
	host = scanHost(stripUserinfo(strings.TrimSpace(host)))
	if host == "" || net.ParseIP(host) != nil {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	s.note("subdomains", host)
}

func readGauLines(r io.Reader, s *scanIngest) error {
	oversized, err := readJSONLines(r, func(line []byte) {
		if s.full() {
			return
		}
		u, host := scanURL(strings.TrimSpace(string(line)))
		if u == "" {
			s.Skipped++
			return
		}
		s.Events++
		s.hosts[host], s.urls[u] = true, true
		s.Assets = append(s.Assets, assetInputItem{Type: "endpoint", URL: u, Method: "GET"})
		if strings.Contains(u, "?") {
			s.note("parameterized_urls", u)
		} else {
			s.note("urls", u)
		}
	})
	s.Oversized += oversized
	return err
}

func (s *scanIngest) addFfuf(raw json.RawMessage) {
	var r ffufResult
	if s.full() {
		return
	}
	if json.Unmarshal(raw, &r) != nil {
		s.Skipped++
		return
	}
	u, host := scanURL(r.URL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host], s.urls[u] = true, true
	item := assetInputItem{Type: "service", URL: u}
	if r.Status > 0 {
		item.StatusCode = &r.Status
	}
	if r.Length > 0 {
		item.ContentLength = &r.Length
	}
	s.Assets = append(s.Assets, item)
	s.note("urls", fmt.Sprintf("%s %d", u, r.Status))
	s.fact(fmt.Sprintf("ffuf: %s returned status %d, %d bytes, %d words, %d lines", u, r.Status, r.Length, r.Words, r.Lines),
		map[string]any{"input": r.Input, "redirectlocation": stripUserinfo(r.Redirect)})
}
