package traffic

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPlainHTTPKeepAliveCrossHostLeak(t *testing.T) {
	var (
		mu         sync.Mutex
		hostASeen  []string
		hostBSeen  []string
		leakedData []string
	)

	hostA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hostASeen = append(hostASeen, r.URL.Path)
		if r.URL.Path == "/2" || strings.Contains(r.Header.Get("Authorization"), "secret-token") || strings.Contains(r.Header.Get("Cookie"), "secret-cookie") {
			leakedData = append(leakedData, r.Method+" "+r.URL.Path+" Host="+r.Host+" Auth="+r.Header.Get("Authorization")+" Cookie="+r.Header.Get("Cookie"))
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "from-hostA")
	}))
	defer hostA.Close()

	hostB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hostBSeen = append(hostBSeen, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "from-hostB")
	}))
	defer hostB.Close()

	_, _, proxyURL := startProxy(t)
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	uA, err := url.Parse(hostA.URL)
	if err != nil {
		t.Fatal(err)
	}
	uB, err := url.Parse(hostB.URL)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("sequential_keepalive", func(t *testing.T) {
		mu.Lock()
		hostASeen = nil
		hostBSeen = nil
		leakedData = nil
		mu.Unlock()

		conn, err := net.DialTimeout("tcp", pu.Host, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		br := bufio.NewReader(conn)

		req1 := "GET " + hostA.URL + "/1 HTTP/1.1\r\n" +
			"Host: " + uA.Host + "\r\n" +
			"Connection: keep-alive\r\n\r\n"
		if _, err := io.WriteString(conn, req1); err != nil {
			t.Fatalf("write req1: %v", err)
		}
		resp1, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read resp1: %v", err)
		}
		body1, _ := io.ReadAll(resp1.Body)
		resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK || string(body1) != "from-hostA" {
			t.Fatalf("resp1 = (%d, %q), want (200, from-hostA)", resp1.StatusCode, string(body1))
		}
		if !resp1.Close {
			t.Fatalf("resp1.Close = false, want true (Connection: close)")
		}

		// Request 2 on the SAME raw TCP connection to Host B with sensitive headers.
		req2 := "GET " + hostB.URL + "/2 HTTP/1.1\r\n" +
			"Host: " + uB.Host + "\r\n" +
			"Authorization: Bearer secret-token\r\n" +
			"Cookie: sid=secret-cookie\r\n" +
			"Connection: close\r\n\r\n"
		if _, err := io.WriteString(conn, req2); err == nil {
			resp2, rerr := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
			if rerr == nil {
				body2, _ := io.ReadAll(resp2.Body)
				resp2.Body.Close()
				if resp2.StatusCode == http.StatusOK && string(body2) != "from-hostB" {
					t.Fatalf("resp2 routed to wrong origin: (%d, %q)", resp2.StatusCode, string(body2))
				}
			}
		}

		mu.Lock()
		defer mu.Unlock()
		if len(leakedData) > 0 {
			t.Fatalf("Host A received Host B request/credentials: %v", leakedData)
		}
		if len(hostASeen) != 1 || hostASeen[0] != "/1" {
			t.Fatalf("hostASeen = %v, want [/1]", hostASeen)
		}
	})

	t.Run("pipelined_keepalive", func(t *testing.T) {
		mu.Lock()
		hostASeen = nil
		hostBSeen = nil
		leakedData = nil
		mu.Unlock()

		conn, err := net.DialTimeout("tcp", pu.Host, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		pipelined := "GET " + hostA.URL + "/1 HTTP/1.1\r\n" +
			"Host: " + uA.Host + "\r\n" +
			"Connection: keep-alive\r\n\r\n" +
			"GET " + hostB.URL + "/2 HTTP/1.1\r\n" +
			"Host: " + uB.Host + "\r\n" +
			"Authorization: Bearer secret-token\r\n" +
			"Cookie: sid=secret-cookie\r\n" +
			"Connection: keep-alive\r\n\r\n"
		if _, err := io.WriteString(conn, pipelined); err != nil {
			t.Fatalf("write pipelined: %v", err)
		}

		br := bufio.NewReader(conn)
		resp1, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read resp1: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp1.Body)
		resp1.Body.Close()

		// Proxy closes after resp1, so reading resp2 must fail (EOF) or never hit Host A.
		if resp2, rerr := http.ReadResponse(br, &http.Request{Method: http.MethodGet}); rerr == nil {
			body2, _ := io.ReadAll(resp2.Body)
			resp2.Body.Close()
			if resp2.StatusCode == http.StatusOK && string(body2) != "from-hostB" {
				t.Fatalf("pipelined resp2 routed to wrong origin: (%d, %q)", resp2.StatusCode, string(body2))
			}
		}

		mu.Lock()
		defer mu.Unlock()
		if len(leakedData) > 0 {
			t.Fatalf("Host A received Host B pipelined request/credentials: %v", leakedData)
		}
		if len(hostASeen) != 1 || hostASeen[0] != "/1" {
			t.Fatalf("hostASeen = %v, want [/1]", hostASeen)
		}
	})
}
