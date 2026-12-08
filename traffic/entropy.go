package traffic

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/egress"
)

const (
	entropyDefaultSamples = 64
	entropyMinSamples     = 20
	entropyMaxSamples     = 500
	entropyConcurrency    = 4
	entropyCallTimeout    = 35 * time.Second
)

// EntropyVerdict classifies the statistical randomness of a token sample set.
type EntropyVerdict string

const (
	EntropyStrong     EntropyVerdict = "cryptographically_strong"
	EntropyModerate   EntropyVerdict = "moderate_acceptable"
	EntropyWeak       EntropyVerdict = "weak_entropy"
	EntropySequential EntropyVerdict = "predictable_sequential"
)

// FIPS140Result summarizes bit-level statistical randomness tests.
type FIPS140Result struct {
	MonobitPass      bool    `json:"monobit_pass"`
	PokerPass        bool    `json:"poker_pass"`
	RunsPass         bool    `json:"runs_pass"`
	LongRunPass      bool    `json:"long_run_pass"`
	ChiSquarePass    bool    `json:"chi_square_pass"`
	CompressionRatio float64 `json:"compression_ratio"`
}

// EntropyReport contains Shannon entropy, FIPS 140-2 results, and detected patterns.
type EntropyReport struct {
	Collected          int            `json:"collected"`
	UniqueCount        int            `json:"unique_count"`
	AvgLength          float64        `json:"avg_length"`
	EffectiveBits      float64        `json:"effective_entropy_bits"`
	ShannonBitsPerChar float64        `json:"shannon_bits_per_char"`
	FIPS               FIPS140Result  `json:"fips_140_2"`
	PatternsDetected   []string       `json:"patterns_detected,omitempty"`
	Verdict            EntropyVerdict `json:"verdict"`
	SampleTrafficIDs   []string       `json:"sample_traffic_ids,omitempty"`
}

// EntropySpec configures live token harvesting or offline statistical analysis.
type EntropySpec struct {
	FromID      string   `json:"from_id,omitempty"`
	Profile     string   `json:"profile,omitempty"`
	ExtractFrom string   `json:"extract_from,omitempty"` // cookie | header | body_regex | json_path
	ExtractKey  string   `json:"extract_key,omitempty"`
	SampleCount int      `json:"sample_count,omitempty"` // default 64, clamped [20..500]
	Samples     []string `json:"samples,omitempty"`
	TaskID      string   `json:"task_id,omitempty"`
}

// AnalyzeTokenEntropy runs positional Shannon entropy, pattern heuristics, and
// bit-level FIPS 140-2 statistical tests over a slice of token samples.
func AnalyzeTokenEntropy(tokens []string) EntropyReport {
	clean := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if t := strings.TrimSpace(tok); t != "" {
			clean = append(clean, t)
		}
	}
	n := len(clean)
	if n == 0 {
		return EntropyReport{Verdict: EntropyWeak, PatternsDetected: []string{"no_samples"}}
	}

	uniqueSet := make(map[string]struct{}, n)
	totalLen := 0
	minLen := len(clean[0])
	allCharFreq := make(map[byte]int)
	totalChars := 0

	for _, tok := range clean {
		uniqueSet[tok] = struct{}{}
		totalLen += len(tok)
		if len(tok) < minLen {
			minLen = len(tok)
		}
		for i := 0; i < len(tok); i++ {
			allCharFreq[tok[i]]++
			totalChars++
		}
	}

	// Global Shannon bits per character.
	shannonPerChar := 0.0
	for _, cnt := range allCharFreq {
		p := float64(cnt) / float64(totalChars)
		shannonPerChar -= p * math.Log2(p)
	}

	// Per-position Shannon entropy across shared prefix length.
	effectiveBits := 0.0
	var lowVarPos []string
	for pos := 0; pos < minLen; pos++ {
		freq := make(map[byte]int)
		for _, tok := range clean {
			freq[tok[pos]]++
		}
		h := 0.0
		for _, cnt := range freq {
			p := float64(cnt) / float64(n)
			h -= p * math.Log2(p)
		}
		effectiveBits += h
		if h < 0.5 && len(lowVarPos) < 12 {
			lowVarPos = append(lowVarPos, strconv.Itoa(pos))
		}
	}
	// Adjust for sample-size ceiling: with N samples, max observable entropy per
	// position is log2(N). When positions saturate near log2(N) for a uniform
	// alphabet, reflect the alphabet capacity while keeping weak/fixed positions exact.
	maxObsPerPos := math.Log2(float64(n))
	alphabetBits := math.Log2(float64(max(len(allCharFreq), 2)))
	if n >= 16 && alphabetBits > maxObsPerPos {
		est := 0.0
		for pos := 0; pos < minLen; pos++ {
			freq := make(map[byte]int)
			for _, tok := range clean {
				freq[tok[pos]]++
			}
			h := 0.0
			for _, cnt := range freq {
				p := float64(cnt) / float64(n)
				h -= p * math.Log2(p)
			}
			// Scale positions near sample saturation toward alphabet bits.
			if h >= maxObsPerPos*0.85 {
				est += alphabetBits * (h / maxObsPerPos)
			} else {
				est += h
			}
		}
		effectiveBits = est
	}

	var patterns []string
	if len(uniqueSet) < n {
		patterns = append(patterns, fmt.Sprintf("collisions:%d/%d", n-len(uniqueSet), n))
	}
	if len(lowVarPos) > 0 {
		patterns = append(patterns, "low_variance_positions:["+strings.Join(lowVarPos, ",")+"]")
	}
	isSequential := detectSequentialPattern(clean)
	if isSequential {
		patterns = append(patterns, "monotonic_or_sequential_counter")
	}
	if detectTimestampPattern(clean) {
		patterns = append(patterns, "timestamp_component_detected")
	}

	rawBytes, isRawBits := tokensToBitStream(clean)
	fips := runFIPS140Suite(rawBytes, isRawBits)

	failedFIPS := 0
	var checks []bool
	if isRawBits {
		checks = []bool{fips.MonobitPass, fips.PokerPass, fips.RunsPass, fips.LongRunPass, fips.ChiSquarePass}
	} else {
		checks = []bool{fips.ChiSquarePass}
	}
	for _, ok := range checks {
		if !ok {
			failedFIPS++
		}
	}

	minCompRatio := 0.65
	if !isRawBits {
		// Un-decoded 5-6 bit ASCII encodings (e.g., Base32/alphanumeric) pack around 0.62-0.75 under zlib.
		minCompRatio = 0.50
	}
	verdict := EntropyStrong
	switch {
	case isSequential || len(uniqueSet)*2 < n || effectiveBits < 16:
		verdict = EntropySequential
	case effectiveBits < 48 || (isRawBits && failedFIPS >= 3) || (!isRawBits && !fips.ChiSquarePass) || fips.CompressionRatio < minCompRatio:
		verdict = EntropyWeak
	case effectiveBits < 80 || failedFIPS >= 1:
		verdict = EntropyModerate
	}

	return EntropyReport{
		Collected:          n,
		UniqueCount:        len(uniqueSet),
		AvgLength:          round2(float64(totalLen) / float64(n)),
		EffectiveBits:      round2(effectiveBits),
		ShannonBitsPerChar: round2(shannonPerChar),
		FIPS:               fips,
		PatternsDetected:   patterns,
		Verdict:            verdict,
	}
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func isUUIDToken(tok string) (string, bool) {
	if len(tok) != 36 || tok[8] != '-' || tok[13] != '-' || tok[18] != '-' || tok[23] != '-' {
		return "", false
	}
	stripped := tok[:8] + tok[9:13] + tok[14:18] + tok[19:23] + tok[24:]
	if _, err := hex.DecodeString(stripped); err != nil {
		return "", false
	}
	return stripped, true
}

func decodeUUIDRandomHex(stripped string) ([]byte, error) {
	// RFC 4122 UUIDs fix the version nibble (index 12) and top variant bits (index 16);
	// drop those 2 constrained nibbles so FIPS bit/byte uniformity tests the 15 random bytes.
	pureHex := stripped[:12] + stripped[13:16] + stripped[17:]
	return hex.DecodeString(pureHex)
}

func tokensToBitStream(tokens []string) ([]byte, bool) {
	if len(tokens) > 0 {
		// 1. Hex-encoded tokens
		if decoded, ok := tryDecodeAllTokens(tokens, func(tok string) ([]byte, error) {
			if len(tok) == 0 || len(tok)%2 != 0 {
				return nil, errors.New("not even hex")
			}
			return hex.DecodeString(tok)
		}); ok {
			return decoded, true
		}
		// 2. Hyphenated UUID tokens
		if decoded, ok := tryDecodeAllTokens(tokens, func(tok string) ([]byte, error) {
			stripped, ok := isUUIDToken(tok)
			if !ok {
				return nil, errors.New("not uuid")
			}
			return decodeUUIDRandomHex(stripped)
		}); ok {
			return decoded, true
		}
		// 3. Standard/URL Base64 encodings (padded or raw), only when the corpus shows Base64 evidence.
		if hasBase64Evidence(tokens) {
			for _, enc := range []*base64.Encoding{
				base64.StdEncoding,
				base64.RawStdEncoding,
				base64.URLEncoding,
				base64.RawURLEncoding,
			} {
				if decoded, ok := tryDecodeAllTokens(tokens, func(tok string) ([]byte, error) {
					if len(tok) < 8 {
						return nil, errors.New("too short")
					}
					b, err := enc.DecodeString(tok)
					if err != nil || len(b) == 0 {
						return nil, errors.New("bad base64")
					}
					return b, nil
				}); ok {
					return decoded, true
				}
			}
		}
	}
	var out bytes.Buffer
	for _, tok := range tokens {
		out.WriteString(tok)
	}
	return out.Bytes(), false
}

func hasBase64Evidence(tokens []string) bool {
	var hasUpper, hasLower bool
	for _, tok := range tokens {
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			switch {
			case c == '+' || c == '/' || c == '-' || c == '_' || c == '=':
				return true
			case c >= 'A' && c <= 'Z':
				hasUpper = true
			case c >= 'a' && c <= 'z':
				hasLower = true
			}
			if hasUpper && hasLower {
				return true
			}
		}
	}
	return false
}

func tryDecodeAllTokens(tokens []string, fn func(string) ([]byte, error)) ([]byte, bool) {
	var out bytes.Buffer
	for _, tok := range tokens {
		b, err := fn(tok)
		if err != nil {
			return nil, false
		}
		out.Write(b)
	}
	return out.Bytes(), true
}

func runFIPS140Suite(data []byte, isRawBits bool) FIPS140Result {
	totalBits := len(data) * 8
	if totalBits < 64 {
		return FIPS140Result{CompressionRatio: 1.0}
	}

	ones := 0
	runs := 1
	longestRun := 1
	curRun := 1
	prevBit := byte(2)
	var nibbleCounts [16]int
	var byteCounts [256]int

	for _, b := range data {
		byteCounts[b]++
		nibbleCounts[b>>4]++
		nibbleCounts[b&0x0f]++
		for bit := 7; bit >= 0; bit-- {
			v := (b >> uint(bit)) & 1
			if v == 1 {
				ones++
			}
			if prevBit != 2 {
				if v == prevBit {
					curRun++
					if curRun > longestRun {
						longestRun = curRun
					}
				} else {
					runs++
					curRun = 1
				}
			}
			prevBit = v
		}
	}

	monobitPass, pokerPass, runsPass, longRunPass := true, true, true, true
	if isRawBits {
		// 1. Monobit test (z-score < 3.3, matching FIPS 140-2 9725..10275 at 20,000 bits).
		zMono := math.Abs(float64(2*ones-totalBits)) / math.Sqrt(float64(totalBits))
		monobitPass = zMono < 3.3

		// 2. Poker test on 4-bit nibbles (chi-square df=15 < 46.17).
		k := float64(len(data) * 2)
		sumSq := 0.0
		for _, c := range nibbleCounts {
			sumSq += float64(c * c)
		}
		pokerX := (16.0/k)*sumSq - k
		pokerPass = pokerX > 2.16 && pokerX < 46.17

		// 3. Runs transition test.
		expectedRuns := float64(totalBits)/2.0 + 1.0
		stdRuns := math.Sqrt(float64(totalBits)) / 2.0
		runsPass = math.Abs(float64(runs)-expectedRuns)/stdRuns < 3.5

		// 4. Long-run test (< 26 consecutive identical bits per FIPS 140-2).
		longRunPass = longestRun < 26
	}

	// 5. Chi-square over observed non-zero byte alphabet (or full 256 if dense).
	chiPass := chiSquareUniformityPass(byteCounts[:], len(data))

	// 6. Zlib compression ratio.
	var comp bytes.Buffer
	zw := zlib.NewWriter(&comp)
	_, _ = zw.Write(data)
	_ = zw.Close()
	ratio := float64(comp.Len()) / float64(len(data))

	return FIPS140Result{
		MonobitPass:      monobitPass,
		PokerPass:        pokerPass,
		RunsPass:         runsPass,
		LongRunPass:      longRunPass,
		ChiSquarePass:    chiPass,
		CompressionRatio: round2(ratio),
	}
}

func chiSquareUniformityPass(counts []int, total int) bool {
	if total < 32 {
		return true
	}
	observedBins := 0
	for _, c := range counts {
		if c > 0 {
			observedBins++
		}
	}
	if observedBins < 4 {
		return false
	}
	expected := float64(total) / float64(observedBins)
	chi := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		d := float64(c) - expected
		chi += (d * d) / expected
	}
	// Normal approximation to chi-square upper bound at z=3.5: df + 3.5*sqrt(2*df).
	df := float64(observedBins - 1)
	upper := df + 3.5*math.Sqrt(2.0*df)
	return chi <= upper
}

func detectSequentialPattern(tokens []string) bool {
	if len(tokens) < 4 {
		return false
	}
	nums := make([]int64, 0, len(tokens))
	for _, tok := range tokens {
		if v, err := strconv.ParseInt(tok, 10, 64); err == nil {
			nums = append(nums, v)
			continue
		}
		if len(tok) <= 16 {
			if v, err := strconv.ParseInt(tok, 16, 64); err == nil {
				nums = append(nums, v)
				continue
			}
		}
		return false
	}
	inc, dec, smallDelta := 0, 0, 0
	for i := 1; i < len(nums); i++ {
		d := nums[i] - nums[i-1]
		if d > 0 {
			inc++
		} else if d < 0 {
			dec++
		}
		if d >= -1000 && d <= 1000 {
			smallDelta++
		}
	}
	pairs := len(nums) - 1
	return (inc*10 >= pairs*8 || dec*10 >= pairs*8) && smallDelta*10 >= pairs*7
}

func detectTimestampPattern(tokens []string) bool {
	if len(tokens) < 3 {
		return false
	}
	hits := 0
	for _, tok := range tokens {
		if len(tok) >= 10 {
			if v, err := strconv.ParseInt(tok[:10], 10, 64); err == nil && v >= 1500000000 && v <= 2100000000 {
				hits++
			}
		}
	}
	return hits*2 >= len(tokens)
}

// HarvestAndAnalyzeTokens collects N token samples from from_id (or analyzes
// pre-collected spec.Samples directly) and returns a statistical EntropyReport.
func (t *Traffic) HarvestAndAnalyzeTokens(ctx context.Context, spec EntropySpec, opts ToolOptions) (EntropyReport, error) {
	if len(spec.Samples) > 0 {
		return AnalyzeTokenEntropy(spec.Samples), nil
	}
	if t == nil || t.db == nil {
		return EntropyReport{}, errors.New("traffic store unavailable")
	}
	if strings.TrimSpace(spec.FromID) == "" {
		return EntropyReport{}, errors.New("from_id or samples is required")
	}
	extractFrom := strings.ToLower(strings.TrimSpace(spec.ExtractFrom))
	extractKey := strings.TrimSpace(spec.ExtractKey)
	if extractFrom == "" || extractKey == "" {
		return EntropyReport{}, errors.New("extract_from and extract_key are required when harvesting from_id")
	}
	var bodyRe *regexp.Regexp
	switch extractFrom {
	case "cookie", "header", "json_path":
	case "body_regex":
		var err error
		bodyRe, err = regexp.Compile(extractKey)
		if err != nil {
			return EntropyReport{}, fmt.Errorf("invalid extract_key regex: %w", err)
		}
	default:
		return EntropyReport{}, fmt.Errorf("invalid extract_from %q (expected cookie, header, body_regex, or json_path)", spec.ExtractFrom)
	}

	count := spec.SampleCount
	if count <= 0 {
		count = entropyDefaultSamples
	} else if count < entropyMinSamples {
		count = entropyMinSamples
	} else if count > entropyMaxSamples {
		count = entropyMaxSamples
	}

	runCtx, cancel := context.WithTimeout(ctx, entropyCallTimeout)
	defer cancel()

	taskIDNum, taskIDStr := opts.resolveTaskID(ctx, spec.TaskID)
	baseReq, _, err := t.loadExchangeSnapshots(spec.FromID)
	if err != nil {
		return EntropyReport{}, err
	}
	replayReq, err := ApplyStructuredReplayMutations(baseReq, StructuredReplayInput{
		FromID: spec.FromID,
		TaskID: taskIDStr,
	})
	if err != nil {
		return EntropyReport{}, err
	}
	replayReq.SourceTool = "entropy"
	replayReq.DialContext = opts.DialContext
	if prof := strings.TrimSpace(spec.Profile); prof != "" {
		if opts.Session == nil {
			return EntropyReport{}, fmt.Errorf("session profile %q requested, but session manager is unavailable", prof)
		}
		if err := opts.Session.ApplyProfile(runCtx, taskIDNum, prof, &replayReq); err != nil {
			return EntropyReport{}, fmt.Errorf("apply session profile %q: %w", prof, err)
		}
	}

	parsedURL, err := url.Parse(replayReq.URL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return EntropyReport{}, fmt.Errorf("invalid target URL %q", replayReq.URL)
	}
	if opts.CheckURL != nil {
		if err := opts.CheckURL(runCtx, "traffic_token_entropy", parsedURL.String()); err != nil {
			return EntropyReport{}, err
		}
	}
	reqHeader := http.Header{}
	var reqHost string
	for _, h := range replayReq.Headers {
		name := strings.TrimSpace(h.Name)
		if !validHeaderName(name) || strings.ContainsAny(h.Value, "\r\n\x00") {
			continue
		}
		canon := http.CanonicalHeaderKey(name)
		if canon == "Host" {
			reqHost = strings.TrimSpace(h.Value)
			continue
		}
		if replayDropped[canon] {
			continue
		}
		reqHeader.Add(canon, h.Value)
	}
	if _, ok := reqHeader["User-Agent"]; !ok {
		reqHeader["User-Agent"] = []string{""}
	}

	dial := opts.DialContext
	if dial == nil || (t != nil && t.upstream.Load() != nil) {
		dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	tr := &http.Transport{
		DialContext:         dial,
		Proxy:               t.upstreamProxyFunc(),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // matches MITM proxy SslInsecure
		DisableCompression:  true,
		MaxIdleConnsPerHost: entropyConcurrency,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	hostKey := egress.HostKey(parsedURL)

	var (
		mu          sync.Mutex
		collected   = make([]string, 0, count)
		sampleIDs   = make([]string, 0, 3)
		waitErr     error
		errStreak   atomic.Int32
		workCh      = make(chan int, count)
		wg          sync.WaitGroup
		workerCount = min(entropyConcurrency, count)
	)
	for i := 0; i < count; i++ {
		workCh <- i
	}
	close(workCh)

	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range workCh {
				if runCtx.Err() != nil {
					return
				}
				if werr := egress.Current().Wait(runCtx, hostKey); werr != nil {
					if runCtx.Err() == nil {
						mu.Lock()
						if waitErr == nil {
							waitErr = werr
						}
						mu.Unlock()
						cancel()
					}
					return
				}
				if runCtx.Err() != nil {
					return
				}
				var bodyReader io.Reader
				if len(replayReq.Body) > 0 {
					bodyReader = bytes.NewReader(replayReq.Body)
				}
				httpReq, rerr := http.NewRequestWithContext(runCtx, replayReq.Method, parsedURL.String(), bodyReader)
				if rerr != nil {
					if errStreak.Add(1) >= 5 {
						cancel()
						return
					}
					continue
				}
				httpReq.Header = reqHeader.Clone()
				if reqHost != "" {
					httpReq.Host = reqHost
				}
				reqStart := time.Now()
				resp, doErr := client.Do(httpReq)
				if doErr != nil {
					if gov := egress.Current(); gov != nil && isTimeoutError(doErr) {
						gov.ObserveResponse(hostKey, 0, nil, time.Since(reqStart), true)
					}
					if errStreak.Add(1) >= 5 {
						cancel()
						return
					}
					continue
				}
				respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse))
				_ = resp.Body.Close()
				if gov := egress.Current(); gov != nil {
					if readErr != nil && isTimeoutError(readErr) {
						gov.ObserveResponse(hostKey, resp.StatusCode, resp.Header, time.Since(reqStart), true)
					} else if readErr == nil {
						gov.ObserveResponse(hostKey, resp.StatusCode, resp.Header, time.Since(reqStart), false)
					}
				}
				if readErr != nil || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
					if errStreak.Add(1) >= 5 {
						cancel()
						return
					}
					continue
				}
				errStreak.Store(0)
				hdrs := httpHeaderToReplayHeaders(resp.Header, true)
				tok := extractTokenFromResponse(extractFrom, extractKey, bodyRe, hdrs, respBody)
				if tok == "" {
					continue
				}
				mu.Lock()
				collected = append(collected, tok)
				needSample := len(sampleIDs) < 3
				mu.Unlock()
				if needSample {
					notifier := newRecordResultNotifier()
					t.recordViewsWithMeta(
						requestView{method: replayReq.Method, url: parsedURL, proto: "HTTP/1.1", header: reqHeader, rawHost: reqHost, body: replayReq.Body},
						responseView{status: resp.StatusCode, header: resp.Header, body: respBody},
						nil,
						recordMeta{taskID: taskIDStr, isReplay: true, sourceTool: "entropy", notifier: notifier},
					)
					var exID string
					select {
					case exID = <-notifier.ch:
					case <-runCtx.Done():
					case <-t.closed:
					}
					if exID != "" {
						mu.Lock()
						if len(sampleIDs) < 3 {
							sampleIDs = append(sampleIDs, exID)
						}
						mu.Unlock()
					}
				}
			}
		}()
	}
	wg.Wait()

	if len(collected) == 0 {
		if waitErr != nil {
			return EntropyReport{}, waitErr
		}
		return EntropyReport{}, errors.New("no tokens extracted from responses")
	}
	report := AnalyzeTokenEntropy(collected)
	report.SampleTrafficIDs = sampleIDs
	return report, nil
}

func extractTokenFromResponse(from, key string, re *regexp.Regexp, hdrs []ReplayHeader, body []byte) string {
	switch from {
	case "cookie":
		for _, h := range hdrs {
			if !strings.EqualFold(strings.TrimSpace(h.Name), "Set-Cookie") {
				continue
			}
			pair, _, _ := strings.Cut(h.Value, ";")
			k, v, ok := strings.Cut(pair, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), key) {
				return strings.TrimSpace(v)
			}
		}
	case "header":
		for _, h := range hdrs {
			if strings.EqualFold(strings.TrimSpace(h.Name), key) {
				return strings.TrimSpace(h.Value)
			}
		}
	case "body_regex":
		if re == nil {
			return ""
		}
		m := re.FindSubmatch(body)
		if len(m) >= 2 {
			return strings.TrimSpace(string(m[1]))
		}
		if len(m) == 1 {
			return strings.TrimSpace(string(m[0]))
		}
	case "json_path":
		var root any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&root); err != nil {
			return ""
		}
		cur := root
		for _, seg := range strings.Split(key, ".") {
			obj, ok := cur.(map[string]any)
			if !ok {
				return ""
			}
			cur = obj[seg]
		}
		switch v := cur.(type) {
		case string:
			return strings.TrimSpace(v)
		case json.Number:
			return v.String()
		}
	}
	return ""
}
