package r2

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The client talks to the configured endpoint only: a redirect answered
// there is an error, never an address to fetch from.
func TestClientDoesNotFollowRedirects(t *testing.T) {
	var reached atomic.Int32
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.Header().Set("Content-Length", "6")
		_, _ = w.Write([]byte("secret"))
	}))
	defer inner.Close()

	for _, status := range []int{301, 302, 303, 307, 308} {
		store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, inner.URL+"/internal", status)
		}))
		c, err := New(store.URL, "bucket", Credentials{AccessKeyID: "k", SecretAccessKey: "s", Region: "auto"})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		body, _, err := c.Get(ctx, "uploads/x")
		if err == nil {
			_ = body.Close()
			t.Fatalf("%d: GET followed a redirect", status)
		}
		var se *StatusError
		if !errors.As(err, &se) || se.Status != status || !strings.Contains(err.Error(), "redirects are not followed") {
			t.Fatalf("%d: GET answered %v", status, err)
		}
		if Refused(err) {
			t.Fatalf("%d: a redirect counts as a refusal", status)
		}
		if _, err := c.Head(ctx, "uploads/x"); err == nil {
			t.Fatalf("%d: HEAD followed a redirect", status)
		}
		if err := c.Delete(ctx, "uploads/x"); err == nil {
			t.Fatalf("%d: DELETE followed a redirect", status)
		}
		if _, err := c.ListParts(ctx, "uploads/x", "id"); err == nil {
			t.Fatalf("%d: a listing followed a redirect", status)
		}
		store.Close()
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the redirect target was fetched %d times", n)
	}
}

// What the store answered tells a refusal, after which nothing was done,
// from a failure that leaves that open.
func TestClientErrors(t *testing.T) {
	status := 0
	body := ""
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer store.Close()
	c, err := New(store.URL, "bucket", Credentials{AccessKeyID: "k", SecretAccessKey: "s", Region: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	complete := func() error {
		return c.CompleteMultipartUpload(context.Background(), "uploads/x", "id", []Part{{Number: 1, ETag: "e", Size: 1}})
	}

	status, body = 400, "<Error><Code>InvalidPart</Code><Message>no such part</Message></Error>"
	if err := complete(); !Refused(err) || !strings.Contains(err.Error(), "InvalidPart: no such part") {
		t.Fatalf("400: %v", err)
	}
	status, body = 500, "<Error><Code>InternalError</Code></Error>"
	if err := complete(); err == nil || Refused(err) {
		t.Fatalf("500: %v", err)
	}
	// A 200 can carry the error instead.
	status, body = 200, "<Error><Code>InternalError</Code><Message>try again</Message></Error>"
	if err := complete(); err == nil || Refused(err) {
		t.Fatalf("200 with an error document: %v", err)
	}
	status, body = 404, "<Error><Code>NoSuchUpload</Code></Error>"
	if err := complete(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("404: %v", err)
	}
	status, body = 200, "<CompleteMultipartUploadResult/>"
	if err := complete(); err != nil {
		t.Fatalf("200: %v", err)
	}
	// No answer at all.
	store.Close()
	if err := complete(); err == nil || Refused(err) {
		t.Fatalf("no answer: %v", err)
	}
}
