package search

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func siteList(name string) string { return `{"websites":[{"name":"` + name + `"}]}` }

func TestLoadSitesFallsBackInOrder(t *testing.T) {
	const down = 0

	for _, tc := range []struct {
		name   string
		status int
		body   string
		local  string // empty means no data.json in the current directory
		want   string
	}{
		{"download works", http.StatusOK, siteList("remote"), siteList("local"), "remote"},
		{"network down, local copy", down, "", siteList("local"), "local"},
		{"network down, no local copy", down, "", "", "built-in"},
		{"blocked", http.StatusForbidden, "", "", "built-in"},
		{"download is not a site list", http.StatusOK, "<html>", "", "built-in"},
		{"local copy is not a site list", down, "", "[]", "built-in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if tc.local != "" {
				if err := os.WriteFile("data.json", []byte(tc.local), 0600); err != nil {
					t.Fatal(err)
				}
			}
			httpClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				if tc.status == down {
					return nil, errors.New("network down")
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}

			var out bytes.Buffer
			sites, err := loadSites(t.Context(), &out, httpClient, []byte(siteList("built-in")))
			if err != nil {
				t.Fatal(err)
			}
			if len(sites) != 1 || sites[0].Name != tc.want {
				t.Fatalf("sites = %+v, want %s", sites, tc.want)
			}
			if ignored := strings.Contains(out.String(), "Ignoring the local"); ignored != (tc.local == "[]") {
				t.Errorf("output = %q, want a broken local copy reported", out.String())
			}
		})
	}
}
