package proxynova

import (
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

func TestSearchSavesDownloadedResultsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	pnc := &proxyNovaClient{
		fileWriter: file.NewFileWriter(dir),
		out:        io.Discard,
		httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			cancel() // the scan is interrupted just as the answer arrives
			body := `{"count": 1, "lines": ["john@example.com:hunter2"]}`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})},
	}

	if _, err := pnc.Search(ctx, "john"); err != nil {
		t.Fatal(err)
	}

	files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil || len(files) != 1 {
		t.Fatalf("files = %v, err = %v, want one file", files, err)
	}
	saved, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved), "john@example.com") {
		t.Errorf("saved = %q, want the downloaded result", saved)
	}
}
