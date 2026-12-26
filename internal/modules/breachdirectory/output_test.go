package breachdirectory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ibnaleem/gosearch/internal/file"
	"github.com/ibnaleem/gosearch/internal/modules"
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

func TestSearchSavesEveryRowWhenCancelledWhileCracking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	bdc := &breachDirectoryClient{
		fileWriter: file.NewFileWriter(dir),
		out:        io.Discard,
		apiKey:     "key",
		cracker:    cancellingCracker{cancel},
		httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return respond(http.StatusOK, `{"found":2,"result":[{"password":"one***","sha1":"a"},{"password":"two***","sha1":"b"}]}`), nil
		})},
	}

	result, err := bdc.Search(ctx, "john")
	if err != nil || result == nil || result.Summary != "2 breach(es) found" {
		t.Fatalf("Search = %v, %v, want both breaches", result, err)
	}
	if saved := savedOutput(t, dir); !strings.Contains(saved, "cracked") || !strings.Contains(saved, "two***") {
		t.Errorf("saved = %q, want the cracked password and the API's value", saved)
	}
}

func TestSearchPrintsToGivenWriter(t *testing.T) {
	var out bytes.Buffer
	bdc := NewBreachDirectoryClient(&out, nil, nil, "")

	if _, err := bdc.Search(context.Background(), "john"); !errors.Is(err, modules.ErrSkipped) {
		t.Fatalf("Search err = %v, want ErrSkipped", err)
	}

	if !strings.Contains(out.String(), "Skipping Breach Directory") {
		t.Fatalf("output = %q, want the skip notice", out.String())
	}
}
