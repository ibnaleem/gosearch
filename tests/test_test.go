package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestSaveBodyKeepsErrorResponses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no such user", http.StatusNotFound)
	}))
	defer server.Close()

	t.Chdir(t.TempDir())
	if err := saveBody(server.URL, true); err != nil {
		t.Fatal(err)
	}

	body, err := os.ReadFile("response.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "no such user\n" {
		t.Fatalf("saved body = %q, want the 404 page", body)
	}
}

func TestReadBodyAcceptsAnEmptyCompressedBody(t *testing.T) {
	for _, encoding := range []string{"gzip", "deflate", "br"} {
		res := &http.Response{
			Header: http.Header{"Content-Encoding": {encoding}},
			Body:   http.NoBody,
		}

		body, err := readBody(res)
		if err != nil || len(body) != 0 {
			t.Errorf("%s: readBody = %q, %v, want an empty body", encoding, body, err)
		}
	}
}

func TestErrorStatusVerdict(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusOK:                 "",
		http.StatusNotFound:           "already treats this status as not found",
		http.StatusForbidden:          "unless errorCode is set to it",
		http.StatusTooManyRequests:    "Try again later",
		http.StatusServiceUnavailable: "Try again later",
	} {
		got := errorStatusVerdict(status)
		if (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("HTTP %d: verdict = %q, want %q", status, got, want)
		}
	}
}
