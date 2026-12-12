package api

import (
	"crypto/rand"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	authRateLimitWindow      = 5 * time.Minute
	authRateLimitMaxFailures = 10
)

type authFailureLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
}

func newAuthFailureLimiter() *authFailureLimiter {
	return &authFailureLimiter{
		failures: make(map[string][]time.Time),
	}
}

func (l *authFailureLimiter) allow(ip string) bool {
	if ip == "" {
		return true
	}
	cutoff := time.Now().Add(-authRateLimitWindow)

	l.mu.Lock()
	defer l.mu.Unlock()

	entries := l.failures[ip]
	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.failures, ip)
		return true
	}
	l.failures[ip] = kept
	return len(kept) < authRateLimitMaxFailures
}

func (l *authFailureLimiter) recordFailure(ip string) {
	if ip == "" {
		return
	}
	now := time.Now()
	cutoff := now.Add(-authRateLimitWindow)

	l.mu.Lock()
	defer l.mu.Unlock()

	entries := l.failures[ip]
	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	l.failures[ip] = append(kept, now)
}

func (l *authFailureLimiter) reset(ip string) {
	if ip == "" {
		return
	}
	l.mu.Lock()
	delete(l.failures, ip)
	l.mu.Unlock()
}

func generateRandomKey(numBytes int) []byte {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return b
}

// isTrustedProxyPeer returns true when the direct peer is loopback or a private
// network proxy (e.g. Caddy / Docker / Kubernetes ingress).
func isTrustedProxyPeer(c *gin.Context) bool {
	remote := strings.TrimSpace(c.Request.RemoteAddr)
	if remote == "" {
		return false
	}
	host := remote
	if h, _, err := net.SplitHostPort(remote); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

// externalRequestHost resolves the client-facing host (including custom port), preferring
// X-Forwarded-Host only when the request arrives through a trusted reverse proxy.
func externalRequestHost(c *gin.Context) string {
	if isTrustedProxyPeer(c) {
		if xfh := strings.TrimSpace(c.GetHeader("X-Forwarded-Host")); xfh != "" {
			if comma := strings.IndexByte(xfh, ','); comma >= 0 {
				xfh = strings.TrimSpace(xfh[:comma])
			}
			if xfh != "" {
				return xfh
			}
		}
	}
	return c.Request.Host
}

// externalBaseURL returns the external scheme://host[:port] observed by the caller.
func externalBaseURL(c *gin.Context) string {
	scheme := "http"
	if isSecureRequest(c) {
		scheme = "https"
	}
	return scheme + "://" + externalRequestHost(c)
}

// extractAuthSchemeToken parses an HTTP Authorization header with a case-insensitive scheme
// (e.g. "Bearer" or "Basic") per RFC 9110 §11.6.2.
func extractAuthSchemeToken(authHeader, scheme string) (string, bool) {
	gotScheme, rest, ok := strings.Cut(strings.TrimSpace(authHeader), " ")
	if !ok || !strings.EqualFold(gotScheme, scheme) {
		return "", false
	}
	cred := strings.TrimSpace(rest)
	return cred, cred != ""
}
