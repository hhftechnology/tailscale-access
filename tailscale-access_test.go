package v3

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

const listener = "127.0.0.1:18080"

func config() *Config {
	return &Config{ServeListener: listener, AllowedUsers: []string{"alice+ops@example.test"}}
}

func TestConfiguration(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if _, err := New(context.Background(), next, config(), "test"); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		config *Config
	}{
		{"nil", nil},
		{"empty", CreateConfig()},
		{"wildcard address", &Config{ServeListener: ":18080", AllowedUsers: []string{"alice"}}},
		{"LAN address", &Config{ServeListener: "192.0.2.1:18080", AllowedUsers: []string{"alice"}}},
		{"bracketed IPv4", &Config{ServeListener: "[127.0.0.1]:18080", AllowedUsers: []string{"alice"}}},
		{"DNS address", &Config{ServeListener: "localhost:18080", AllowedUsers: []string{"alice"}}},
		{"IPv6", &Config{ServeListener: "[::1]:18080", AllowedUsers: []string{"alice"}}},
		{"no port", &Config{ServeListener: "127.0.0.1", AllowedUsers: []string{"alice"}}},
		{"zero port", &Config{ServeListener: "127.0.0.1:0", AllowedUsers: []string{"alice"}}},
		{"port overflow", &Config{ServeListener: "127.0.0.1:65536", AllowedUsers: []string{"alice"}}},
		{"noncanonical port", &Config{ServeListener: "127.0.0.1:080", AllowedUsers: []string{"alice"}}},
		{"no allowed users", &Config{ServeListener: listener}},
		{"too many users", &Config{ServeListener: listener, AllowedUsers: make([]string, 1025)}},
		{"wildcard login", &Config{ServeListener: listener, AllowedUsers: []string{"*@example.test"}}},
		{"comma list", &Config{ServeListener: listener, AllowedUsers: []string{"bob,alice"}}},
		{"duplicate", &Config{ServeListener: listener, AllowedUsers: []string{"alice", "alice"}}},
		{"CRLF", &Config{ServeListener: listener, AllowedUsers: []string{"alice\r\n"}}},
		{"overlong", &Config{ServeListener: listener, AllowedUsers: []string{strings.Repeat("a", 255)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(context.Background(), next, tc.config, "test"); err == nil {
				t.Fatal("expected configuration rejection")
			}
		})
	}
	if _, err := New(context.Background(), nil, config(), "test"); err == nil {
		t.Fatal("accepted a nil handler")
	}
}

func TestAuthorization(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18080}
	okLogin := "alice+ops@example.test"
	tests := []struct {
		name   string
		local  interface{}
		remote string
		logins []string
		want   int
	}{
		{"allowed", local, "127.0.0.1:22112", []string{okLogin}, 204},
		{"missing identity", local, "127.0.0.1:22112", nil, 403},
		{"other user", local, "127.0.0.1:22112", []string{"bob@example.test"}, 403},
		{"another domain", local, "127.0.0.1:22112", []string{"alice+ops@other.test"}, 403},
		{"not same exact case", local, "127.0.0.1:22112", []string{"Alice+ops@example.test"}, 403},
		{"duplicate values", local, "127.0.0.1:22112", []string{okLogin, okLogin}, 403},
		{"coalesced list", local, "127.0.0.1:22112", []string{okLogin + ",bob"}, 403},
		{"encoded word", local, "127.0.0.1:22112", []string{"=?utf-8?q?alice?="}, 403},
		{"oversized identity", local, "127.0.0.1:22112", []string{strings.Repeat("a", 255)}, 403},
		{"invalid identity", local, "127.0.0.1:22112", []string{"a\x00b"}, 403},
		{"QUIC listener", &net.UDPAddr{IP: local.IP, Port: local.Port}, "127.0.0.1:22112", []string{okLogin}, 403},
		{"IPv4-mapped peer", local, "[::ffff:127.0.0.1]:22112", []string{okLogin}, 403},
		{"external peer", local, "192.0.2.2:22112", []string{okLogin}, 403},
		{"different loopback peer", local, "127.0.0.2:22112", []string{okLogin}, 403},
		{"malformed peer", local, "127.0.0.1", []string{okLogin}, 403},
		{"different entrypoint", &net.TCPAddr{IP: local.IP, Port: 18081}, "127.0.0.1:22112", []string{okLogin}, 403},
		{"missing socket context", nil, "127.0.0.1:22112", []string{okLogin}, 403},
		{"incorrect context type", listener, "127.0.0.1:22112", []string{okLogin}, 403},
		{"typed nil context", (*net.TCPAddr)(nil), "127.0.0.1:22112", []string{okLogin}, 403},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != http.MethodPost || r.URL.RequestURI() != "/resource?q=1" ||
					r.Header.Get("X-Application") != "preserved" || r.Header.Get("X-Forwarded-For") != "127.0.0.1" ||
					r.Header.Get("X-Tailscale-User-Login") != "" || r.Header.Get("X-Auth-Request-User") != "" || r.Header.Get("X-Forwarded-User") != "" ||
					r.Header.Get(loginHeader) != "" || r.Header.Get("Tailscale-User-Name") != "" {
					t.Error("upstream received an incorrectly filtered request")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != "request-body" {
					t.Errorf("body not preserved: %v", err)
				}
				w.WriteHeader(204)
			})
			cfg := config()
			h, err := New(context.Background(), next, cfg, "test")
			if err != nil {
				t.Fatal(err)
			}
			cfg.AllowedUsers[0] = "changed-after-construction"
			req := httptest.NewRequest(http.MethodPost, "https://localhost/resource?q=1", strings.NewReader("request-body"))
			req.RemoteAddr = tc.remote
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("X-Forwarded-For", "127.0.0.1")
			req.Header.Set("Tailscale-User-Name", "Example Display Name")
			req.Header.Set("X-Application", "preserved")
			req.Header.Set("X-Tailscale-User-Login", "ignored@example.test")
			req.Header.Set("X-Auth-Request-User", "ignored")
			req.Header.Set("X-Forwarded-User", "ignored")
			if tc.logins != nil {
				req.Header[loginHeader] = tc.logins
			}
			if tc.local != nil {
				req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, tc.local))
			}
			response := httptest.NewRecorder()
			h.ServeHTTP(response, req)
			if response.Code != tc.want {
				t.Fatalf("status %d, want %d", response.Code, tc.want)
			}
			if tc.want == 403 {
				if calls != 0 || response.Body.String() != "Forbidden\n" ||
					response.Header().Get("Cache-Control") != "no-store" ||
					response.Header().Get("Set-Cookie") != "" {
					t.Fatal("denial is not closed, generic, and non-cacheable")
				}
			} else if calls != 1 || req.Header.Get(loginHeader) != okLogin {
				t.Fatal("allowed request did not reach upstream or original request was mutated")
			}
		})
	}
}

func TestConfigurationAcceptsLimits(t *testing.T) {
	users := make([]string, 1024)
	for i := range users {
		users[i] = fmt.Sprintf("user%d@example.test", i)
	}
	cases := map[string]*Config{
		"1024 entries": {ServeListener: listener, AllowedUsers: users},
		"254 bytes":    {ServeListener: listener, AllowedUsers: []string{strings.Repeat("a", 254)}},
		"port 1":       {ServeListener: "127.0.0.1:1", AllowedUsers: []string{"alice"}},
		"port 65535":   {ServeListener: "127.0.0.1:65535", AllowedUsers: []string{"alice"}},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(context.Background(), http.NotFoundHandler(), cfg, "test"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDecisionLogs(t *testing.T) {
	cfg := config()
	h, err := New(context.Background(), http.NotFoundHandler(), cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	a, ok := h.(*access)
	if !ok || a.debug != nil {
		t.Fatal("decision logging must be opt-in")
	}
	cfg.DebugDecisionLogs = true
	h, err = New(context.Background(), http.NotFoundHandler(), cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	a, ok = h.(*access)
	if !ok || a.debug == nil {
		t.Fatal("debug logging not configured")
	}
	var out bytes.Buffer
	a.debug = log.New(&out, "", 0)
	local := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18080}
	cases := []struct {
		reason string
		local  *net.TCPAddr
		remote string
		login  string
	}{
		{"listener", nil, "127.0.0.1:12345", cfg.AllowedUsers[0]},
		{"peer", local, "192.0.2.1:12345", cfg.AllowedUsers[0]},
		{"identity", local, "127.0.0.1:12345", ""},
		{"allowlist", local, "127.0.0.1:12345", "blocked@example.test"},
		{"allowed", local, "127.0.0.1:12345", cfg.AllowedUsers[0]},
	}
	for _, tc := range cases {
		t.Run(tc.reason, func(t *testing.T) {
			out.Reset()
			r := httptest.NewRequest(http.MethodGet, "http://example.test/private?token=redact", nil)
			r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, tc.local))
			r.RemoteAddr = tc.remote
			r.Header.Set(loginHeader, tc.login)
			a.ServeHTTP(httptest.NewRecorder(), r)
			want := fmt.Sprintf("level=debug event=access_decision allowed=%t reason=%s\n", tc.reason == "allowed", tc.reason)
			if out.String() != want {
				t.Fatalf("decision log should contain only the fixed fields: %q", out.String())
			}
		})
	}
}

func FuzzValidLogin(f *testing.F) {
	shape := regexp.MustCompile(`\A[A-Za-z0-9@._+\-]{1,254}\z`)
	for _, input := range []string{"", "alice+ops@example.test", "not an account", strings.Repeat("a", 254), strings.Repeat("a", 255)} {
		f.Add(input)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if validLogin(input) != shape.MatchString(input) {
			t.Fatal("login validation disagrees with the documented byte grammar")
		}
	})
}
