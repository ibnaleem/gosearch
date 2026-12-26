package github

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ibnaleem/gosearch/internal/file"
)

func TestSearchEmailFromCommitsChecksTheAuthor(t *testing.T) {
	for _, tc := range []struct {
		name, author, want string // empty want: the email is left out
	}{
		{"same user", `{"login":"ALICE"}`, ":: 001 :: a@example.com (A)\n"},
		{"other user", `{"login":"bob"}`, ""},
		{"unlinked", `null`, ":: 001 :: a@example.com (A) [not linked to a GitHub account]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			ghc := &gitHubClient{
				fileWriter: file.NewFileWriter(t.TempDir()),
				out:        &out,
				httpClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					body := `{"commit":{"author":{"email":"a@example.com","name":"A"}},"author":` + tc.author + `}`
					if strings.HasSuffix(r.URL.Path, "/events/public") {
						body = `[{"type":"PushEvent","repo":{"name":"alice/repo"},"payload":{"head":"abc"}}]`
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
				})},
			}

			emails, err := ghc.searchEmailFromCommits(context.Background(), "alice")
			if err != nil {
				t.Fatal(err)
			}
			if got := len(emails) == 1; got != (tc.want != "") {
				t.Errorf("emails = %v", emails)
			}
			// drop the color codes around each line
			plain := strings.NewReplacer("\x1b[92m", "", "\x1b[32m", "", "\x1b[0m", "").Replace(out.String())
			if !strings.Contains(plain, tc.want) {
				t.Errorf("output = %q, want %q", plain, tc.want)
			}
		})
	}
}
