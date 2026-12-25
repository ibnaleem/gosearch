package vantaprism

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ibnaleem/gosearch/internal/file"
	"github.com/ibnaleem/gosearch/internal/modules"
)

const twoMachines = `{"data":{"machines":[
	{"date_compromised":"2024-11","stealer_family":"Lumma","os":"Windows 10","country":"BR","ip":"203.0.*.*","credentials":42,"services":17,"top_logins":["b***b@example.com","b***1"]},
	{"date_compromised":"2025-02","stealer_family":"RedLine","os":"Windows 11","country":"IN","credentials":8,"services":5}
]},"nextCursor":null}`

// newClient builds the real client against a fake API, so no test touches the
// live service. It records the request URI the module sent.
func newClient(t *testing.T, status int, body string) (*vantaPrismClient, *bytes.Buffer, string, *string) {
	t.Helper()

	var sent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = r.URL.RequestURI()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	var out bytes.Buffer
	dir := t.TempDir()

	vpc := NewVantaPrismClient(&out, file.NewFileWriter(dir)).(*vantaPrismClient)
	vpc.baseURL = server.URL + "/v1/osint/username"

	return vpc, &out, dir, &sent
}

func savedOutput(t *testing.T, dir string) string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return ""
	}

	content, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}

	return string(content)
}

func TestSearchFound(t *testing.T) {
	vpc, out, dir, sent := newClient(t, http.StatusOK, twoMachines)

	result, err := vpc.Search(context.Background(), "mr robot")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if result == nil || result.Summary != "2 infection(s) found" {
		t.Fatalf("result = %+v", result)
	}
	if *sent != "/v1/osint/username?value=mr+robot&limit=25" {
		t.Errorf("request = %q", *sent)
	}

	for _, want := range []string{"Found 2 info-stealer infection(s)", "Lumma", "2025-02", "Windows 11", "IN", "Saved Logins       : 42", "203.0.*.*", "Top Logins         : b***b@example.com, b***1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(out.String(), "http") {
		t.Error("output contains a link")
	}
	if saved := savedOutput(t, dir); !strings.Contains(saved, "RedLine") {
		t.Errorf("output file = %q", saved)
	}
}

func TestSearchMoreThanOnePage(t *testing.T) {
	vpc, out, _, _ := newClient(t, http.StatusOK, strings.Replace(twoMachines, `"nextCursor":null`, `"nextCursor":"abc"`, 1))

	result, err := vpc.Search(context.Background(), "bob")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if result == nil || result.Summary != "2+ infection(s) found" {
		t.Fatalf("result = %+v", result)
	}
	if !strings.Contains(out.String(), "Found 2+ info-stealer") {
		t.Errorf("output = %q", out.String())
	}
}

func TestSearchCapsAnOversizedPage(t *testing.T) {
	machines := strings.TrimSuffix(strings.Repeat(`{"stealer_family":"Lumma"},`, pageSize+1), ",")
	vpc, out, _, _ := newClient(t, http.StatusOK, `{"data":{"machines":[`+machines+`]},"nextCursor":null}`)

	result, err := vpc.Search(context.Background(), "bob")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if result == nil || result.Summary != "25+ infection(s) found" {
		t.Fatalf("result = %+v", result)
	}
	if shown := strings.Count(out.String(), "Stealer Family"); shown != pageSize {
		t.Errorf("machines shown = %d, want %d", shown, pageSize)
	}
}

func TestMissingFieldsAreUnknown(t *testing.T) {
	vpc, out, dir, _ := newClient(t, http.StatusOK, `{"data":{"machines":[{"credentials":36,"services":31}]},"nextCursor":null}`)

	if _, err := vpc.Search(context.Background(), "bob"); err != nil {
		t.Fatalf("Search: %v", err)
	}
	saved := savedOutput(t, dir)
	for _, label := range []string{"Stealer Family", "Date Compromised", "Operating System", "Country", "IP", "Top Logins"} {
		want := fmt.Sprintf("%-18s : Unknown", label)
		if !strings.Contains(out.String(), want) || !strings.Contains(saved, want) {
			t.Errorf("output or saved file lacks %q", want)
		}
	}
}

func TestSearchNotFound(t *testing.T) {
	vpc, out, dir, _ := newClient(t, http.StatusOK, `{"data":{"machines":[]},"nextCursor":null}`)

	result, err := vpc.Search(context.Background(), "nobody")
	if err != nil || result != nil {
		t.Fatalf("Search = %+v, %v", result, err)
	}
	if !strings.Contains(out.String(), "No VantaPrism infections found") {
		t.Errorf("output = %q", out.String())
	}
	if saved := savedOutput(t, dir); saved != "" {
		t.Errorf("output file written: %q", saved)
	}
}

func TestRateLimitIsASkip(t *testing.T) {
	vpc, out, _, _ := newClient(t, http.StatusTooManyRequests, `{"error":{"code":"rate_limited","message":"Too many requests"}}`)

	result, err := vpc.Search(context.Background(), "bob")
	if result != nil || !errors.Is(err, modules.ErrSkipped) {
		t.Fatalf("Search = %+v, %v, want ErrSkipped", result, err)
	}
	if !strings.Contains(out.String(), "rate limit reached, skipping") {
		t.Errorf("output = %q", out.String())
	}
}

func TestServerErrorIsAnError(t *testing.T) {
	vpc, _, _, _ := newClient(t, http.StatusServiceUnavailable, `{"error":{"code":"overloaded"}}`)

	if _, err := vpc.Search(context.Background(), "bob"); err == nil || !strings.HasPrefix(err.Error(), "VantaPrism(buildRequest)") {
		t.Fatalf("err = %v", err)
	}
}

func TestUnexpectedShapeIsAnError(t *testing.T) {
	for _, body := range []string{`{"something":"else"}`, `{"data":{}}`, `{"data":{"machines":null}}`} {
		vpc, _, _, _ := newClient(t, http.StatusOK, body)

		if _, err := vpc.Search(context.Background(), "bob"); err == nil {
			t.Errorf("%s: expected an error", body)
		}
	}
}
