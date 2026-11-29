package llm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsRetryableStatusIncludes529(t *testing.T) {
	if !isRetryableStatus(529) {
		t.Fatal("529 overloaded_error should be retryable")
	}
	if !isRetryableStatus(429) || isRetryableStatus(400) || isRetryableStatus(401) {
		t.Fatal("unexpected retry classification")
	}
}

func TestDoStreamWithMaxRetriesZeroAndRetryAfterError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "4")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "slow down")
	}))
	defer srv.Close()

	ctx := WithMaxRetries(context.Background(), 0)
	_, err := doStream(ctx, Config{Format: FormatAnthropic, HTTPClient: srv.Client()}, srv.URL, []byte(`{}`), func(*http.Request) {}, "anthropic")
	if err == nil {
		t.Fatal("expected HTTP error")
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 attempt with WithMaxRetries(ctx, 0), got %d", calls.Load())
	}
	var httpErr *HTTPStatusError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected *HTTPStatusError, got %T (%v)", err, err)
	}
	if httpErr.StatusCode != 429 || httpErr.RetryAfter != 4*time.Second {
		t.Fatalf("httpErr = %+v, want 429 / 4s", httpErr)
	}
}

func TestSSEScannerIdleTimeout(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	scan := newSSEScannerWithIdleTimeout(pr, 40*time.Millisecond)
	defer scan.Close()

	_, _, err := scan.next()
	if !errors.Is(err, ErrStreamIdleTimeout) {
		t.Fatalf("err = %v, want ErrStreamIdleTimeout", err)
	}
}

func TestClassifyErrorAndClampRetryAfter(t *testing.T) {
	for _, code := range []int{408, 429, 500, 502, 503, 504, 520, 522, 524, 529} {
		if !IsRetryableStatus(code) {
			t.Fatalf("IsRetryableStatus(%d) = false, want true", code)
		}
	}
	for _, code := range []int{400, 401, 402, 403, 404, 413, 422} {
		if IsRetryableStatus(code) {
			t.Fatalf("IsRetryableStatus(%d) = true, want false", code)
		}
	}
	if got := ClampRetryAfter(500*time.Millisecond, 25*time.Second, 15*time.Second); got != 15*time.Second {
		t.Fatalf("ClampRetryAfter(0.5s, 25s, 15s) = %v, want 15s", got)
	}
	if got := ClampRetryAfter(2*time.Second, 1*time.Second, 15*time.Second); got != 2*time.Second {
		t.Fatalf("ClampRetryAfter(2s, 1s, 15s) = %v, want 2s", got)
	}
	typed := &HTTPStatusError{Prefix: "gateway", StatusCode: 524, Body: "nested status 400 text"}
	if got := StatusCodeOf(typed); got != 524 {
		t.Fatalf("StatusCodeOf = %d, want 524", got)
	}
	if !IsTransientError(typed) {
		t.Fatal("524 should be transient")
	}
	wrapped := wrapConnectError(context.Background(), typed)
	if !IsConnectRetriesExhausted(wrapped) {
		t.Fatal("wrapped error should report IsConnectRetriesExhausted")
	}
	var hse *HTTPStatusError
	if !errors.As(wrapped, &hse) || hse.StatusCode != 524 {
		t.Fatalf("errors.As through ConnectError failed: %v", wrapped)
	}
}

func TestRetryBudgetPrimaryFastRetrySkips429(t *testing.T) {
	t.Run("503 gets 1 fast retry and recovers", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}))
		defer srv.Close()

		ctx := WithRetryBudget(context.Background(), RetryBudget{
			MaxRetries: 1,
			MaxWait:    5 * time.Millisecond,
			Skip429:    true,
		})
		resp, err := doStream(ctx, Config{Format: FormatOpenAI, HTTPClient: srv.Client(), RetryInterval: 2 * time.Millisecond}, srv.URL, []byte(`{}`), func(*http.Request) {}, "openai")
		if err != nil {
			t.Fatalf("expected recovery on fast retry, got %v", err)
		}
		resp.Body.Close()
		if got := calls.Load(); got != 2 {
			t.Fatalf("calls = %d, want 2", got)
		}
	})

	t.Run("429 fails over immediately when Skip429 is set", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		ctx := WithRetryBudget(context.Background(), RetryBudget{
			MaxRetries: 1,
			MaxWait:    5 * time.Millisecond,
			Skip429:    true,
		})
		_, err := doStream(ctx, Config{Format: FormatOpenAI, HTTPClient: srv.Client()}, srv.URL, []byte(`{}`), func(*http.Request) {}, "openai")
		if err == nil {
			t.Fatal("expected 429 error")
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1 (Skip429 must skip retry)", got)
		}
		if !IsConnectRetriesExhausted(err) {
			t.Fatal("expected ConnectError wrapper")
		}
	})
}

func TestIsTransientErrorAllowsQuotaMetric429AndRejectsBillingQuota(t *testing.T) {
	rpmErr := &HTTPStatusError{
		Prefix:     "openai",
		StatusCode: http.StatusTooManyRequests,
		Body:       "Quota exceeded for quota metric 'Generate Requests Per Minute'",
	}
	if !IsTransientError(rpmErr) {
		t.Fatalf("expected transient 429 quota_metric RPM error to be transient, got false")
	}
	billingErr := &HTTPStatusError{
		Prefix:     "openai",
		StatusCode: http.StatusPaymentRequired,
		Body:       "exceeded your current quota, check billing",
	}
	if IsTransientError(billingErr) {
		t.Fatalf("expected billing quota exhaustion to be non-transient, got true")
	}
}

func TestHTTPStatusErrorCapturesSafeDiagnosticHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		w.Header().Set("anthropic-ratelimit-unified-status", "rejected")
		w.Header().Set("anthropic-ratelimit-unified-5h-status", "rejected")
		w.Header().Set("x-should-retry", "false")
		w.Header().Set("Set-Cookie", "secret-session=should-never-appear")
		w.Header().Set("Authorization", "Bearer top-secret")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"Error"}}`)
	}))
	defer srv.Close()

	ctx := WithMaxRetries(context.Background(), 0)
	_, err := doStream(ctx, Config{Format: FormatAnthropic, HTTPClient: srv.Client()}, srv.URL, []byte(`{}`), func(*http.Request) {}, "anthropic")
	if err == nil {
		t.Fatal("expected HTTP 429 error")
	}
	msg := err.Error()
	for _, want := range []string{"retry-after=0", "rl-status=rejected", "rl-5h=rejected", "should-retry=false"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error %q missing diagnostic hint %q", msg, want)
		}
	}
	for _, secret := range []string{"secret-session", "top-secret"} {
		if strings.Contains(msg, secret) {
			t.Fatalf("error %q leaked sensitive header %q", msg, secret)
		}
	}
	if got := StatusCodeOf(err); got != 429 {
		t.Fatalf("StatusCodeOf = %d, want 429", got)
	}
}

func TestDoStream429SkipsRetryOnShouldRetryFalseAndQuotaExhausted(t *testing.T) {
	t.Run("x_should_retry_false_skips_retry", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("x-should-retry", "FALSE")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, "rate limit rejected")
		}))
		defer srv.Close()

		_, err := doStream(context.Background(), Config{
			Format:        FormatAnthropic,
			HTTPClient:    srv.Client(),
			MaxRetries:    3,
			RetryInterval: time.Millisecond,
		}, srv.URL, []byte(`{}`), func(*http.Request) {}, "anthropic")
		if err == nil {
			t.Fatal("expected 429 error")
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1 (x-should-retry: false must skip retries)", got)
		}
	})

	t.Run("quota_exhausted_429_skips_retry_and_preserves_body", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"type":"insufficient_quota","message":"You exceeded your current quota"}}`)
		}))
		defer srv.Close()

		_, err := doStream(context.Background(), Config{
			Format:        FormatOpenAI,
			HTTPClient:    srv.Client(),
			MaxRetries:    3,
			RetryInterval: time.Millisecond,
		}, srv.URL, []byte(`{}`), func(*http.Request) {}, "openai")
		if err == nil {
			t.Fatal("expected 429 quota error")
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1 (quota exhaustion must skip retries)", got)
		}
		if !strings.Contains(err.Error(), "insufficient_quota") {
			t.Fatalf("error %q did not preserve response body", err.Error())
		}
	})

	t.Run("transient_429_still_retries", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, "rate limit exceeded, try again")
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}))
		defer srv.Close()

		resp, err := doStream(context.Background(), Config{
			Format:        FormatOpenAI,
			HTTPClient:    srv.Client(),
			MaxRetries:    2,
			RetryInterval: time.Millisecond,
		}, srv.URL, []byte(`{}`), func(*http.Request) {}, "openai")
		if err != nil {
			t.Fatalf("expected transient 429 to recover on retry, got %v", err)
		}
		resp.Body.Close()
		if got := calls.Load(); got != 2 {
			t.Fatalf("calls = %d, want 2", got)
		}
	})
}

func TestSSEScannerTouchesWatchdogAfterReadLine(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	scan := newSSEScannerWithIdleTimeout(pr, 80*time.Millisecond)
	defer scan.Close()

	go func() {
		_, _ = io.WriteString(pw, "data: first\n")
		time.Sleep(50 * time.Millisecond)
		// Complete first event at t=50ms; without post-readLine touchWatchdog(),
		// lastActivity would remain at t=0ms and expire at t=80ms while caller works.
		_, _ = io.WriteString(pw, "\n")
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(pw, "data: second\n\n")
		_ = pw.Close()
	}()

	_, d1, err := scan.next()
	if err != nil || d1 != "first" {
		t.Fatalf("first event = (%q, %v), want (first, nil)", d1, err)
	}
	// Simulate caller work for 45ms (now t=95ms > 80ms from start, but only 45ms since t=50ms).
	time.Sleep(45 * time.Millisecond)

	_, d2, err := scan.next()
	if err != nil || d2 != "second" {
		t.Fatalf("second event = (%q, %v), want (second, nil)", d2, err)
	}
}

// LLM-R4-04: After a 401 triggers one forceRefresh=true TokenFunc call,
// subsequent transient retries (e.g. 503) must pass forceRefresh=false.
func TestDoStreamForceRefreshOnlyOnceAfter401(t *testing.T) {
	var reqCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch reqCount.Add(1) {
		case 1:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "expired token")
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "temporarily unavailable")
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer srv.Close()

	var forceFlags []bool
	resp, err := doStream(context.Background(), Config{
		Format:        FormatOpenAI,
		HTTPClient:    srv.Client(),
		MaxRetries:    2,
		RetryInterval: time.Millisecond,
		TokenFunc: func(_ context.Context, forceRefresh bool) (string, error) {
			forceFlags = append(forceFlags, forceRefresh)
			return "tok", nil
		},
	}, srv.URL, []byte(`{}`), func(*http.Request) {}, "openai")
	if err != nil {
		t.Fatalf("doStream failed: %v", err)
	}
	resp.Body.Close()

	want := []bool{false, true, false}
	if len(forceFlags) != len(want) {
		t.Fatalf("TokenFunc forceRefresh sequence = %v, want %v", forceFlags, want)
	}
	for i := range want {
		if forceFlags[i] != want[i] {
			t.Fatalf("TokenFunc forceRefresh sequence = %v, want %v", forceFlags, want)
		}
	}
}

// LLM-R5-02: In-stream SSE and HTTP-200 JSON error decoders across Anthropic,
// OpenAI Chat Completions, and OpenAI Responses must preserve error.type /
// error.code and return *HTTPStatusError with canonical HTTP status codes.
func TestProviderPayloadErrorsPreserveStatusAndClassification(t *testing.T) {
	t.Run("anthropic_frame_and_response", func(t *testing.T) {
		cases := []struct {
			errType   string
			msg       string
			wantCode  int
			transient bool
			overflow  bool
		}{
			{"api_error", "Internal server error", http.StatusInternalServerError, true, false},
			{"overloaded_error", "Overloaded", 529, true, false},
			{"rate_limit_error", "Rate limited", http.StatusTooManyRequests, true, false},
			{"authentication_error", "Invalid key", http.StatusUnauthorized, false, false},
			{"permission_error", "Forbidden", http.StatusForbidden, false, false},
			{"invalid_request_error", "Bad request", http.StatusBadRequest, false, false},
			{"request_too_large", "Prompt exceeds limit", http.StatusRequestEntityTooLarge, false, true},
		}
		for _, tc := range cases {
			payload := `{"type":"error","error":{"type":"` + tc.errType + `","message":"` + tc.msg + `"}}`
			_, _, frameErr := parseAnthropicFrame(payload)
			_, _, _, respErr := parseAnthropicResponse([]byte(payload))
			for label, err := range map[string]error{"frame": frameErr, "response": respErr} {
				if err == nil {
					t.Fatalf("anthropic %s %s: expected error", tc.errType, label)
				}
				var httpErr *HTTPStatusError
				if !errors.As(err, &httpErr) {
					t.Fatalf("anthropic %s %s: expected *HTTPStatusError, got %T (%v)", tc.errType, label, err, err)
				}
				if got := StatusCodeOf(err); got != tc.wantCode {
					t.Fatalf("anthropic %s %s: StatusCodeOf = %d, want %d (%v)", tc.errType, label, got, tc.wantCode, err)
				}
				if got := IsTransientError(err); got != tc.transient {
					t.Fatalf("anthropic %s %s: IsTransientError = %v, want %v (%v)", tc.errType, label, got, tc.transient, err)
				}
				if got := IsContextOverflow(err); got != tc.overflow {
					t.Fatalf("anthropic %s %s: IsContextOverflow = %v, want %v (%v)", tc.errType, label, got, tc.overflow, err)
				}
				if !strings.Contains(httpErr.Body, tc.errType) || !strings.Contains(httpErr.Body, tc.msg) {
					t.Fatalf("anthropic %s %s: Body = %q, want type and message preserved", tc.errType, label, httpErr.Body)
				}
			}
		}
	})

	t.Run("openai_chat_frame_and_response", func(t *testing.T) {
		cases := []struct {
			name      string
			payload   string
			wantCode  int
			wantTag   string
			transient bool
			quota     bool
			overflow  bool
		}{
			{
				name:      "server_error_prose",
				payload:   `{"error":{"type":"server_error","message":"The server had an error while processing your request."}}`,
				wantCode:  http.StatusInternalServerError,
				wantTag:   "server_error",
				transient: true,
			},
			{
				name:      "rate_limit_exceeded_code",
				payload:   `{"error":{"type":"requests","code":"rate_limit_exceeded","message":"Slow down"}}`,
				wantCode:  http.StatusTooManyRequests,
				wantTag:   "rate_limit_exceeded",
				transient: true,
			},
			{
				name:     "insufficient_quota",
				payload:  `{"error":{"type":"insufficient_quota","code":"insufficient_quota","message":"No credit left"}}`,
				wantCode: http.StatusPaymentRequired,
				wantTag:  "insufficient_quota",
				quota:    true,
			},
			{
				name:     "invalid_api_key_overrides_invalid_request_type",
				payload:  `{"error":{"type":"invalid_request_error","code":"invalid_api_key","message":"Incorrect API key"}}`,
				wantCode: http.StatusUnauthorized,
				wantTag:  "invalid_api_key",
			},
			{
				name:     "context_length_exceeded",
				payload:  `{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"Too many tokens"}}`,
				wantCode: http.StatusBadRequest,
				wantTag:  "context_length_exceeded",
				overflow: true,
			},
			{
				name:      "numeric_gateway_code",
				payload:   `{"error":{"code":502,"message":"Upstream provider error"}}`,
				wantCode:  http.StatusBadGateway,
				wantTag:   "502",
				transient: true,
			},
		}
		for _, tc := range cases {
			_, _, _, _, frameErr := parseOpenAIFrame(tc.payload, newOpenAIToolStreamState())
			_, _, _, respErr := parseOpenAIResponse([]byte(tc.payload))
			for label, err := range map[string]error{"frame": frameErr, "response": respErr} {
				if err == nil {
					t.Fatalf("openai %s %s: expected error", tc.name, label)
				}
				var httpErr *HTTPStatusError
				if !errors.As(err, &httpErr) {
					t.Fatalf("openai %s %s: expected *HTTPStatusError, got %T (%v)", tc.name, label, err, err)
				}
				if got := StatusCodeOf(err); got != tc.wantCode {
					t.Fatalf("openai %s %s: StatusCodeOf = %d, want %d (%v)", tc.name, label, got, tc.wantCode, err)
				}
				if got := IsTransientError(err); got != tc.transient {
					t.Fatalf("openai %s %s: IsTransientError = %v, want %v (%v)", tc.name, label, got, tc.transient, err)
				}
				if got := IsQuotaExhausted(err); got != tc.quota {
					t.Fatalf("openai %s %s: IsQuotaExhausted = %v, want %v (%v)", tc.name, label, got, tc.quota, err)
				}
				if got := IsContextOverflow(err); got != tc.overflow {
					t.Fatalf("openai %s %s: IsContextOverflow = %v, want %v (%v)", tc.name, label, got, tc.overflow, err)
				}
				if !strings.Contains(httpErr.Body, tc.wantTag) {
					t.Fatalf("openai %s %s: Body = %q, want %q", tc.name, label, httpErr.Body, tc.wantTag)
				}
			}
		}
	})

	t.Run("openai_responses_frame_and_response", func(t *testing.T) {
		frameCases := []struct {
			event     string
			payload   string
			wantCode  int
			wantTag   string
			transient bool
			quota     bool
		}{
			{
				event:     "response.failed",
				payload:   `{"type":"response.failed","response":{"status":"failed","error":{"code":"server_error","message":"An error occurred while processing your request."}}}`,
				wantCode:  http.StatusInternalServerError,
				wantTag:   "server_error",
				transient: true,
			},
			{
				event:     "response.failed",
				payload:   `{"type":"response.failed","response":{"status":"failed","error":{"code":"rate_limit_exceeded","message":"Rate limit reached"}}}`,
				wantCode:  http.StatusTooManyRequests,
				wantTag:   "rate_limit_exceeded",
				transient: true,
			},
			{
				event:    "response.failed",
				payload:  `{"type":"response.failed","response":{"status":"failed","error":{"code":"insufficient_quota","message":"Quota exhausted"}}}`,
				wantCode: http.StatusPaymentRequired,
				wantTag:  "insufficient_quota",
				quota:    true,
			},
			{
				event:    "response.failed",
				payload:  `{"type":"response.failed","response":{"status":"failed","error":{"code":"invalid_request_error","message":"Bad input"}}}`,
				wantCode: http.StatusBadRequest,
				wantTag:  "invalid_request_error",
			},
			{
				event:    "error",
				payload:  `{"type":"error","code":"invalid_api_key","message":"Bad key"}`,
				wantCode: http.StatusUnauthorized,
				wantTag:  "invalid_api_key",
			},
		}
		for _, tc := range frameCases {
			_, _, err := parseResponsesFrame(tc.event, tc.payload)
			if err == nil {
				t.Fatalf("responses frame %s: expected error", tc.wantTag)
			}
			var httpErr *HTTPStatusError
			if !errors.As(err, &httpErr) {
				t.Fatalf("responses frame %s: expected *HTTPStatusError, got %T (%v)", tc.wantTag, err, err)
			}
			if got := StatusCodeOf(err); got != tc.wantCode {
				t.Fatalf("responses frame %s: StatusCodeOf = %d, want %d (%v)", tc.wantTag, got, tc.wantCode, err)
			}
			if got := IsTransientError(err); got != tc.transient {
				t.Fatalf("responses frame %s: IsTransientError = %v, want %v (%v)", tc.wantTag, got, tc.transient, err)
			}
			if got := IsQuotaExhausted(err); got != tc.quota {
				t.Fatalf("responses frame %s: IsQuotaExhausted = %v, want %v (%v)", tc.wantTag, got, tc.quota, err)
			}
			if !strings.Contains(httpErr.Body, tc.wantTag) {
				t.Fatalf("responses frame %s: Body = %q, want %q", tc.wantTag, httpErr.Body, tc.wantTag)
			}
		}

		_, _, _, respErr := parseResponsesResponse([]byte(`{"status":"failed","error":{"code":"server_error","message":"The server had an error"}}`))
		if got := StatusCodeOf(respErr); got != http.StatusInternalServerError || !IsTransientError(respErr) {
			t.Fatalf("parseResponsesResponse server_error: status=%d transient=%v err=%v", got, IsTransientError(respErr), respErr)
		}
		_, _, _, quotaErr := parseResponsesResponse([]byte(`{"status":"failed","error":{"code":"insufficient_quota","message":"Out of quota"}}`))
		if got := StatusCodeOf(quotaErr); got != http.StatusPaymentRequired || !IsQuotaExhausted(quotaErr) || IsTransientError(quotaErr) {
			t.Fatalf("parseResponsesResponse insufficient_quota: status=%d quota=%v transient=%v err=%v", got, IsQuotaExhausted(quotaErr), IsTransientError(quotaErr), quotaErr)
		}
	})
}

// LLM-R5-04: doStream must fast-fail HTTP 429 when Retry-After exceeds the
// 15s connect retry cap instead of burning 45s retrying before the window ends.
func TestDoStreamFastFails429WithLongRetryAfter(t *testing.T) {
	t.Run("long_retry_after_fails_immediately", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, "rate limit window exceeded")
		}))
		defer srv.Close()

		start := time.Now()
		_, err := doStream(context.Background(), Config{
			Format:        FormatAnthropic,
			HTTPClient:    srv.Client(),
			MaxRetries:    3,
			RetryInterval: time.Millisecond,
		}, srv.URL, []byte(`{}`), func(*http.Request) {}, "anthropic")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected 429 error")
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1 (must fast-fail when Retry-After > 15s)", got)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("fast-fail took %v, expected immediate return", elapsed)
		}
		if got := StatusCodeOf(err); got != http.StatusTooManyRequests {
			t.Fatalf("StatusCodeOf = %d, want 429", got)
		}
		if got := RetryAfterOf(err); got != 60*time.Second {
			t.Fatalf("RetryAfterOf = %v, want 60s", got)
		}
		if !IsConnectRetriesExhausted(err) {
			t.Fatal("expected ConnectError wrapper")
		}
	})

	t.Run("short_retry_after_still_retries", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "0.01")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, "brief throttle")
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}))
		defer srv.Close()

		resp, err := doStream(context.Background(), Config{
			Format:        FormatAnthropic,
			HTTPClient:    srv.Client(),
			MaxRetries:    2,
			RetryInterval: time.Millisecond,
		}, srv.URL, []byte(`{}`), func(*http.Request) {}, "anthropic")
		if err != nil {
			t.Fatalf("expected recovery after short Retry-After, got %v", err)
		}
		resp.Body.Close()
		if got := calls.Load(); got != 2 {
			t.Fatalf("calls = %d, want 2", got)
		}
	})
}

// LLM-R6-03: doStream must apply x-should-retry: false and Retry-After > 15s
// fast-fail checks to all IsRetryableStatus responses (such as 503, 529, 500),
// not just 429.
func TestDoStreamNon429FastFailsOnLongRetryAfterAndShouldRetryFalse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"503_service_unavailable", http.StatusServiceUnavailable},
		{"529_overloaded", 529},
		{"500_internal_error", http.StatusInternalServerError},
	} {
		t.Run(tc.name+"_long_retry_after", func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "upstream overloaded")
			}))
			defer srv.Close()

			start := time.Now()
			_, err := doStream(context.Background(), Config{
				Format:        FormatAnthropic,
				HTTPClient:    srv.Client(),
				MaxRetries:    3,
				RetryInterval: time.Millisecond,
			}, srv.URL, []byte(`{}`), func(*http.Request) {}, "anthropic")
			elapsed := time.Since(start)
			if err == nil {
				t.Fatalf("expected HTTP %d error", tc.status)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("calls = %d, want 1 (must fast-fail when Retry-After > 15s)", got)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("fast-fail took %v, expected immediate return", elapsed)
			}
			if got := StatusCodeOf(err); got != tc.status {
				t.Fatalf("StatusCodeOf = %d, want %d", got, tc.status)
			}
			if got := RetryAfterOf(err); got != 60*time.Second {
				t.Fatalf("RetryAfterOf = %v, want 60s", got)
			}
			if !IsConnectRetriesExhausted(err) {
				t.Fatal("expected ConnectError wrapper")
			}
		})

		t.Run(tc.name+"_x_should_retry_false", func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("x-should-retry", "false")
				w.Header().Set("Retry-After", "5")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "do not retry")
			}))
			defer srv.Close()

			_, err := doStream(context.Background(), Config{
				Format:        FormatAnthropic,
				HTTPClient:    srv.Client(),
				MaxRetries:    3,
				RetryInterval: time.Millisecond,
			}, srv.URL, []byte(`{}`), func(*http.Request) {}, "anthropic")
			if err == nil {
				t.Fatalf("expected HTTP %d error", tc.status)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("calls = %d, want 1 (x-should-retry: false must skip retries)", got)
			}
			if got := StatusCodeOf(err); got != tc.status {
				t.Fatalf("StatusCodeOf = %d, want %d", got, tc.status)
			}
			if got := RetryAfterOf(err); got != 5*time.Second {
				t.Fatalf("RetryAfterOf = %v, want 5s", got)
			}
		})
	}

	t.Run("503_short_retry_after_still_retries", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "0.01")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "brief hiccup")
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}))
		defer srv.Close()

		resp, err := doStream(context.Background(), Config{
			Format:        FormatAnthropic,
			HTTPClient:    srv.Client(),
			MaxRetries:    2,
			RetryInterval: time.Millisecond,
		}, srv.URL, []byte(`{}`), func(*http.Request) {}, "anthropic")
		if err != nil {
			t.Fatalf("expected recovery after short Retry-After on 503, got %v", err)
		}
		resp.Body.Close()
		if got := calls.Load(); got != 2 {
			t.Fatalf("calls = %d, want 2", got)
		}
	})
}

// LLM-R6-05: Anthropic billing_error payloads (both SSE frames and HTTP-200
// JSON error bodies) must map to HTTP 402 so IsQuotaExhausted returns true even
// when the body message omits "credit balance" phrasing.
func TestAnthropicBillingErrorMapsTo402AndQuotaExhausted(t *testing.T) {
	payload := `{"type":"error","error":{"type":"billing_error","message":"Account suspended by billing system"}}`
	_, _, frameErr := parseAnthropicFrame(payload)
	_, _, _, respErr := parseAnthropicResponse([]byte(payload))

	for label, err := range map[string]error{"frame": frameErr, "response": respErr} {
		if err == nil {
			t.Fatalf("anthropic billing_error %s: expected error", label)
		}
		var httpErr *HTTPStatusError
		if !errors.As(err, &httpErr) {
			t.Fatalf("anthropic billing_error %s: expected *HTTPStatusError, got %T (%v)", label, err, err)
		}
		if got := StatusCodeOf(err); got != http.StatusPaymentRequired {
			t.Fatalf("anthropic billing_error %s: StatusCodeOf = %d, want 402 (%v)", label, got, err)
		}
		if !IsQuotaExhausted(err) {
			t.Fatalf("anthropic billing_error %s: IsQuotaExhausted = false, want true (%v)", label, err)
		}
		if IsTransientError(err) {
			t.Fatalf("anthropic billing_error %s: IsTransientError = true, want false (%v)", label, err)
		}
	}
}
