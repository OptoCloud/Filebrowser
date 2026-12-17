package httpx

import (
	"net/http"
	"strings"
)

// ContentDisposition builds an RFC 6266 header value.
func ContentDisposition(kind, name string) string {
	ascii := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' || r == '%' || r == ';' {
			return '_'
		}
		return r
	}, name)
	return kind + `; filename="` + ascii + `"; filename*=UTF-8''` + PathEscape(name)
}

// PathEscape percent-encodes everything except RFC 3986 unreserved characters,
// which makes the result valid both as a URL path segment and as an RFC 5987
// ext-value.
func PathEscape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}

// UserContentHeaders sets the restrictive headers used for every response
// carrying user file bytes.
func UserContentHeaders(w http.ResponseWriter, contentType string, inline bool, name string) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	if inline {
		h.Set("Content-Type", contentType)
		h.Set("Content-Disposition", ContentDisposition("inline", name))
		if contentType == "application/pdf" {
			h.Set("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'")
		} else {
			h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
		}
	} else {
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Disposition", ContentDisposition("attachment", name))
		h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	}
}
