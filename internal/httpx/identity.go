// Package httpx holds small HTTP helpers shared by handlers.
package httpx

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"filebrowser/internal/files"
	"filebrowser/internal/store"
)

type ctxKey int

const (
	identityKey ctxKey = iota
	ipKey
)

// Identity is the authenticated caller.
// Identity is who a request acts as: a user's session, or an API token of
// the user's, in which case Session is nil and Access is the token's part
// of the user's access.
type Identity struct {
	User    *store.User
	Session *store.Session
	Token   *store.APIToken
	Access  *files.Access
	// Recheck, if set, runs again what let the request in (see Current).
	Recheck func() (*Identity, error)
}

func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, identityKey, id)
}

func IdentityFrom(ctx context.Context) *Identity {
	id, _ := ctx.Value(identityKey).(*Identity)
	return id
}

func WithIP(ctx context.Context, ip string) context.Context { return context.WithValue(ctx, ipKey, ip) }

func IP(ctx context.Context) string {
	ip, _ := ctx.Value(ipKey).(string)
	return ip
}

// LimitKey is the client's rate-limit key: its IP address, or for IPv6 its
// /64, since one subscriber typically holds a whole /64 and could otherwise
// rotate through fresh buckets.
func LimitKey(ctx context.Context) string {
	ip := IP(ctx)
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() {
		return ip
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// ClientIP returns the client address. header is believed only when the
// direct peer is one of the trusted proxies. It may hold a list
// (X-Forwarded-For: client, proxy1, ...): each proxy appends the address it
// received from, so the right-most entry that is not itself a trusted proxy is
// the client, and anything further left could have been forged by it.
func ClientIP(r *http.Request, header string, trusted []netip.Prefix) string {
	host := PeerAddr(r)
	peer, err := netip.ParseAddr(host)
	if header == "" || err != nil || !inPrefixes(peer.Unmap(), trusted) {
		return host
	}
	parts := strings.Split(strings.Join(r.Header.Values(header), ","), ",")
	for i, part := range slices.Backward(parts) {
		a, err := netip.ParseAddr(strings.TrimSpace(part))
		if err != nil {
			break
		}
		if a = a.Unmap(); i == 0 || !inPrefixes(a, trusted) {
			return a.String()
		}
	}
	return host
}

// PeerAddr is the address of the direct peer (the proxy, if there is one).
func PeerAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
