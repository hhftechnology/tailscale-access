// Package v3 gates Traefik routes behind a local Tailscale Serve proxy.
package v3

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
)

const (
	loginHeader     = "Tailscale-User-Login"
	maxLoginLength  = 254
	maxAllowedUsers = 1024
)

// Config contains the dedicated Serve listener and the exact permitted logins.
type Config struct {
	ServeListener     string   `json:"serveListener,omitempty"`
	AllowedUsers      []string `json:"allowedUsers,omitempty"`
	DebugDecisionLogs bool     `json:"debugDecisionLogs,omitempty"`
}

// CreateConfig deliberately grants no access by default.
func CreateConfig() *Config { return &Config{} }

type access struct {
	next     http.Handler
	listener string
	users    map[string]struct{}
	debug    *log.Logger
}

// New validates and snapshots the policy before Traefik installs it.
func New(_ context.Context, next http.Handler, cfg *Config, _ string) (http.Handler, error) {
	if cfg == nil || next == nil {
		return nil, errors.New("missing configuration or downstream handler")
	}
	host, port, err := net.SplitHostPort(cfg.ServeListener)
	if err != nil || host != "127.0.0.1" || cfg.ServeListener != net.JoinHostPort(host, port) {
		return nil, errors.New("serveListener must be 127.0.0.1 with an explicit TCP port")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 || strconv.FormatUint(portNumber, 10) != port {
		return nil, errors.New("serveListener requires a canonical TCP port from 1 to 65535")
	}
	if len(cfg.AllowedUsers) == 0 || len(cfg.AllowedUsers) > maxAllowedUsers {
		return nil, errors.New("allowedUsers must contain between 1 and 1024 exact logins")
	}
	users := make(map[string]struct{}, len(cfg.AllowedUsers))
	for _, login := range cfg.AllowedUsers {
		if !validLogin(login) {
			return nil, errors.New("allowedUsers contains an invalid login")
		}
		if _, found := users[login]; found {
			return nil, errors.New("allowedUsers contains a duplicate login")
		}
		users[login] = struct{}{}
	}
	a := &access{next: next, listener: cfg.ServeListener, users: users}
	if cfg.DebugDecisionLogs {
		a.debug = log.New(os.Stderr, "tailscale-access ", log.LstdFlags|log.LUTC)
	}
	return a, nil
}

// Allow only bounded, exact printable ASCII identifiers, not display names,
// encoded words, lists, or patterns. Tailscale account emails work as-is.
func validLogin(login string) bool {
	if len(login) == 0 || len(login) > maxLoginLength {
		return false
	}
	for i := 0; i < len(login); i++ {
		b := login[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || strings.ContainsRune("@._+-", rune(b)) {
			continue
		}
		return false
	}
	return true
}

// decision returns one of a fixed set of reason codes. No request data is logged.
func (a *access) decision(r *http.Request) string {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if !ok || addr == nil || addr.String() != a.listener {
		return "listener"
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host != "127.0.0.1" {
		return "peer"
	}
	logins := r.Header.Values(loginHeader)
	if len(logins) != 1 || !validLogin(logins[0]) {
		return "identity"
	}
	if _, allowed := a.users[logins[0]]; !allowed {
		return "allowlist"
	}
	return "allowed"
}

func stripIdentityHeader(name string) bool {
	name = strings.ToLower(name)
	if strings.HasPrefix(name, "tailscale-") || strings.HasPrefix(name, "x-tailscale-") ||
		strings.HasPrefix(name, "x-auth-request-") {
		return true
	}
	switch name {
	case "x-forwarded-user", "x-forwarded-email", "x-forwarded-groups", "x-remote-user", "remote-user":
		return true
	default:
		return false
	}
}

func (a *access) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reason := a.decision(r)
	allowed := reason == "allowed"
	if a.debug != nil {
		a.debug.Printf("level=debug event=access_decision allowed=%t reason=%s", allowed, reason)
	}
	if !allowed {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	// This gate never supplies identity to upstream apps.
	forwarded := r.WithContext(r.Context())
	forwarded.Header = r.Header.Clone()
	for name := range forwarded.Header {
		if stripIdentityHeader(name) {
			delete(forwarded.Header, name)
		}
	}
	a.next.ServeHTTP(w, forwarded)
}
