package darkradar

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestClient(t *testing.T, status int, body string) (*darkRadarClient, *bytes.Buffer, *string) {
	t.Helper()
	var gotQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	var out bytes.Buffer
	return &darkRadarClient{out: &out, httpClient: server.Client(), endpoint: server.URL}, &out, &gotQuery
}

func TestSearchFound(t *testing.T) {
	drc, out, query := newTestClient(t, http.StatusOK, `{"success":true,"data":{"found":true,"lastSeen":"2026-11","services":"100-999","stealerFamily":"LUMMAC","source":{"name":"Dark Radar","details":"https://darkradar.com/register"}}}`)

	result, err := drc.Search(context.Background(), "mrrobot")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if result == nil || result.Module != "DarkRadar" {
		t.Fatalf("result = %+v, want a DarkRadar result", result)
	}
	if !strings.Contains(*query, "searchType=username") || !strings.Contains(*query, "searchValue=mrrobot") {
		t.Fatalf("query = %q, want username search for mrrobot", *query)
	}
	for _, want := range []string{"LUMMAC", "2026-11", "100-999"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output = %q, want %q", out.String(), want)
		}
	}
}

func TestSearchNotFound(t *testing.T) {
	drc, out, _ := newTestClient(t, http.StatusOK, `{"success":true,"data":{"found":false}}`)

	result, err := drc.Search(context.Background(), "nobody")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if result != nil {
		t.Fatalf("result = %+v, want nil when not found", result)
	}
	if !strings.Contains(out.String(), "No Dark Radar infostealer record found") {
		t.Fatalf("output = %q, want the not-found notice", out.String())
	}
}

func TestSearchRateLimited(t *testing.T) {
	drc, _, _ := newTestClient(t, http.StatusTooManyRequests, `{"success":false,"message":"You have reached today's free search limit."}`)

	if _, err := drc.Search(context.Background(), "mrrobot"); err == nil || !strings.Contains(err.Error(), "DarkRadar") {
		t.Fatalf("err = %v, want a DarkRadar-labelled error", err)
	}
}
