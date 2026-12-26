package leakcheck

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ibnaleem/gosearch/internal/file"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func respond(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

// cancellingCracker cracks one hash, then ends the search.
type cancellingCracker struct{ cancel context.CancelFunc }

func (c cancellingCracker) CrackHash(context.Context, string) (string, error) {
	c.cancel()
	return "cracked", nil
}

func savedOutput(t *testing.T, dir string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil || len(files) != 1 {
		t.Fatalf("output files = %v (err %v), want one", files, err)
	}
	content, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestSearchKeepsLeaksFoundBeforeAFailedLookup(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first       string
		wantSummary string // empty means Search returns the error
	}{
		{"leaks found", `{"success":true,"found":5}`, "5 leak(s) found (incomplete, not every lookup worked)"},
		{"nothing found", `{"success":false,"error":"Not found"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var out bytes.Buffer
			lc := &leakcheckClient{
				fileWriter: file.NewFileWriter(t.TempDir()),
				out:        &out,
				httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					calls++
					switch calls {
					case 1:
						return respond(http.StatusOK, tc.first), nil
					case 2:
						return respond(http.StatusOK, `{"success":false,"error":"Not found"}`), nil
					default:
						return respond(http.StatusTooManyRequests, ""), nil
					}
				})},
			}

			result, err := lc.Search(context.Background(), "john")

			if calls != 3 {
				t.Errorf("sent %d requests, want 3: stop at the first failure", calls)
			}
			if tc.wantSummary == "" {
				if err == nil {
					t.Fatalf("result = %v, want an error", result)
				}
				return
			}
			if err != nil {
				t.Fatalf("Search err = %v, want the partial total", err)
			}
			if result.Summary != tc.wantSummary {
				t.Errorf("summary = %q, want %q", result.Summary, tc.wantSummary)
			}
			if !strings.Contains(out.String(), "rate limit") {
				t.Errorf("output = %q, want the lookup error", out.String())
			}
		})
	}
}

func TestSearchChecksEmailsWhenTheUsernameIsRejected(t *testing.T) {
	calls := 0
	lc := &leakcheckClient{
		fileWriter: file.NewFileWriter(t.TempDir()),
		out:        io.Discard,
		httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return respond(http.StatusOK, `{"success":false,"error":"Enter at least 3 characters to search"}`), nil
			}
			return respond(http.StatusOK, `{"success":true,"found":2}`), nil
		})},
	}

	result, err := lc.Search(context.Background(), "ab")
	if err != nil {
		t.Fatalf("Search err = %v, want the email leaks", err)
	}
	if want := "10 leak(s) found (incomplete, not every lookup worked)"; result.Summary != want {
		t.Errorf("summary = %q, want %q", result.Summary, want)
	}
}

func TestLookupReportsAPIErrors(t *testing.T) {
	for _, tc := range []struct {
		apiKey, message string
		wantErr         bool
	}{
		{"", "Not found", false},
		{"", "Limit reached", true},
		{"key", "Not found", false},
		{"key", "Limit reached", true},
	} {
		var out bytes.Buffer
		lc := &leakcheckClient{
			out:    &out,
			apiKey: tc.apiKey,
			httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return respond(http.StatusOK, `{"success":false,"error":"`+tc.message+`"}`), nil
			})},
		}

		_, err := lc.lookup(context.Background(), "john", "john")

		if (err != nil) != tc.wantErr {
			t.Errorf("key %q, %q: err = %v, want error %v", tc.apiKey, tc.message, err, tc.wantErr)
		}
		if got := strings.Contains(out.String(), "No leaks found"); got == tc.wantErr {
			t.Errorf("key %q, %q: output = %q", tc.apiKey, tc.message, out.String())
		}
	}
}

func TestSearchProSavesEveryRowWhenCancelledWhileCracking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	first, second := strings.Repeat("a", 40), strings.Repeat("b", 40)
	dir := t.TempDir()
	lc := &leakcheckClient{
		fileWriter: file.NewFileWriter(dir),
		out:        io.Discard,
		apiKey:     "key",
		cracker:    cancellingCracker{cancel},
		httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return respond(http.StatusOK, `{"success":true,"found":2,"result":[{"password":"`+first+`"},{"password":"`+second+`"}]}`), nil
		})},
	}

	found, err := lc.searchPro(ctx, "john", "john")
	if err != nil || found != 2 {
		t.Fatalf("searchPro = %d, %v, want 2, nil", found, err)
	}
	if saved := savedOutput(t, dir); !strings.Contains(saved, "cracked") || !strings.Contains(saved, second) {
		t.Errorf("saved = %q, want the cracked password and the uncracked hash", saved)
	}
}
