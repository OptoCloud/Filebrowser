package httpx

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIPTrustsOnlyProxies(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("CF-Connecting-IP", "1.2.3.4")
	r.RemoteAddr = "127.0.0.1:5000"
	if got := ClientIP(r, "CF-Connecting-IP", trusted); got != "1.2.3.4" {
		t.Errorf("from proxy: %s", got)
	}
	r.RemoteAddr = "203.0.113.5:5000"
	if got := ClientIP(r, "CF-Connecting-IP", trusted); got != "203.0.113.5" {
		t.Errorf("spoofed header believed: %s", got)
	}
}

func TestRedactPath(t *testing.T) {
	for in, want := range map[string]string{
		"/s/abc/file": "/s/***/file", "/x/tok/name": "/x/***/name", "/invite/tok": "/invite/***", "/api/files": "/api/files",
		// Paths the mux redirects to the clean one, which names the token.
		"//s/abc/file": "/s/***/file", "/./invite/tok": "/invite/***", "/a/../x/tok/name": "/x/***/name",
		// Also where the path looks like a token path as it is, with
		// something else in the token's place.
		"/s/./tok/file": "/s/***/file", "/s/a/../tok/file": "/s/***/file", "/s/../s/tok": "/s/***",
		"/x/./tok/name": "/x/***/name", "/invite/./tok": "/invite/***", "/s//tok/file": "/s/***/file",
		"/s/a/../../x/tok/name": "/x/***/name", "/s/tok/": "/s/***/", "/s/./tok/": "/s/***/",
		// What cleans to no token path keeps what it began with hidden.
		"/s/tok/../..": "/s/***/../..", "/invite/tok/..": "/invite/***/..",
		// Not a token, and logged as it came.
		"//api//files": "//api//files", "/files/s/abc": "/files/s/abc", "/": "/", "": "",
	} {
		if got := RedactPath(in); got != want {
			t.Errorf("RedactPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// A browser reports whole addresses: the token is hidden wherever the path
// begins, and what follows the path is not kept.
func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://share.example/s/abcDEF123/file?dl=1#frag": "https://share.example/s/***/file",
		"https://share.example/s/abcDEF123":                "https://share.example/s/***",
		"https://files.example/invite/tok-en_1":            "https://files.example/invite/***",
		"https://share.example:8443/x/sig.payload/a%20b":   "https://share.example:8443/x/***/a b",
		"https://user:pw@share.example/s/abc":              "https://share.example/s/***",
		"https://share.example/%73/abc/file":               "https://share.example/s/***/file",
		"https://share.example//s/abc/file":                "https://share.example/s/***/file",
		"https://share.example/s/./abc/file":               "https://share.example/s/***/file",
		"https://share.example/s/a/../abc":                 "https://share.example/s/***",
		"https://share.example/s/%2e/abc/file":             "https://share.example/s/***/file",
		"//share.example/s/abc":                            "//share.example/s/***",
		"/s/abc/file?password=hunter2":                     "/s/***/file",
		"https://files.example/files/docs?token=secret":    "https://files.example/files/docs",
		"https://files.example/_app/immutable/entry/a.js":  "https://files.example/_app/immutable/entry/a.js",
		"data:text/html,<a href=/s/abc>":                   "data:",
		"blob:https://share.example/1b2c":                  "blob:",
		"inline":                                           "inline",
		"eval":                                             "eval",
		"trusted-types-sink":                               "trusted-types-sink",
		"":                                                 "",
		// Not parseable as an address: not logged.
		"https://share.example/s/abc%zz/file?k=v": "(not an address)",
		"ht tp://share.example/s/abc":             "(not an address)",
		"https://share.example/s%2Fabc%zz":        "(not an address)",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		`Element innerHTML|<a href="/s/abcDEF/file">`: `Element innerHTML|<a href="/s/***/file">`,
		"see https://share.example/invite/tok now":    "see https://share.example/invite/*** now",
		"no address here":                         "no address here",
		"https://share.example/s%2FabcDEF%2Ffile": "https://share.example/s/***",
		"/S/abcDEF and /Invite/tok":               "/S/*** and /Invite/***",
	} {
		if got := RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientIPForwardedForList(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := map[string]string{
		"198.51.100.7":                    "198.51.100.7",
		"198.51.100.7, 10.0.0.2":          "198.51.100.7", // our second proxy appended itself
		"6.6.6.6, 198.51.100.7":           "198.51.100.7", // left-most entry is client-controlled
		"6.6.6.6, 198.51.100.7, 10.0.0.2": "198.51.100.7",
		"garbage, 198.51.100.7":           "198.51.100.7",
		"198.51.100.7, garbage":           "10.0.0.1", // unparseable: trust nothing past it
		"::ffff:198.51.100.7":             "198.51.100.7",
		"2001:db8::1, 10.0.0.3":           "2001:db8::1",
		"10.0.0.9, 10.0.0.8":              "10.0.0.9", // all proxies: the first one
	}
	for hdr, want := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.1:5000"
		r.Header.Set("X-Forwarded-For", hdr)
		if got := ClientIP(r, "X-Forwarded-For", trusted); got != want {
			t.Errorf("X-Forwarded-For %q: got %s, want %s", hdr, got, want)
		}
	}
}

func TestLimitKeyGroupsIPv6Subnets(t *testing.T) {
	key := func(ip string) string { return LimitKey(WithIP(t.Context(), ip)) }
	if key("2001:db8:1:2::1") != key("2001:db8:1:2:ffff::9") {
		t.Error("addresses in one /64 got different keys")
	}
	if key("2001:db8:1:2::1") == key("2001:db8:1:3::1") {
		t.Error("different /64s share a key")
	}
	if key("198.51.100.7") != "198.51.100.7" {
		t.Errorf("IPv4 key = %q", key("198.51.100.7"))
	}
}
