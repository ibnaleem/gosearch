package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func respondJSON(t *testing.T, value any) *http.Response {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body)))}
}

// fullPage is a page of followed accounts that starts with the given logins.
func fullPage(logins ...string) []gitHubFollowersResponse {
	page := make([]gitHubFollowersResponse, pageSize)
	for i := range page {
		page[i].Login = fmt.Sprintf("other-%d", i)
	}
	for i, login := range logins {
		page[i].Login = login
	}
	return page
}

func TestFindMutualFollowers(t *testing.T) {
	boom := errors.New("boom")

	for _, tc := range []struct {
		name         string
		following    int // accounts the user follows
		page         func(n string) ([]gitHubFollowersResponse, error)
		want         []string
		wantRequests int
		wantErr      bool
	}{
		{"follows pagination", pageSize + 1, func(n string) ([]gitHubFollowersResponse, error) {
			if n == "1" {
				return fullPage("alice"), nil
			}
			return []gitHubFollowersResponse{{Login: "carol"}}, nil
		}, []string{"alice"}, 2, false},
		{"stops when every follower matched", 2 * pageSize, func(string) ([]gitHubFollowersResponse, error) {
			return fullPage("alice", "bob"), nil
		}, []string{"alice", "bob"}, 1, false},
		{"counts an account repeated on the next page once", 3 * pageSize, func(n string) ([]gitHubFollowersResponse, error) {
			if n == "3" {
				return fullPage("bob"), nil
			}
			return fullPage("alice"), nil
		}, []string{"alice", "bob"}, 3, false},
		{"keeps matches found before a failure", 2 * pageSize, func(n string) ([]gitHubFollowersResponse, error) {
			if n == "1" {
				return fullPage("alice"), nil
			}
			return nil, boom
		}, []string{"alice"}, 2, true},
		{"completes a list that ends on the last allowed page", maxFollowingPages * pageSize, func(string) ([]gitHubFollowersResponse, error) {
			return fullPage(), nil
		}, nil, maxFollowingPages, false},
		{"reports a list longer than the cap", maxFollowingPages*pageSize + 1, func(string) ([]gitHubFollowersResponse, error) {
			return fullPage(), nil
		}, nil, maxFollowingPages, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			ghc := &gitHubClient{httpClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.URL.Path != "/users/someone/following" || r.URL.Query().Get("per_page") != fmt.Sprint(pageSize) {
					t.Errorf("unexpected request %s", r.URL)
				}
				page, err := tc.page(r.URL.Query().Get("page"))
				if err != nil {
					return nil, err
				}
				return respondJSON(t, page), nil
			})}}

			got, err := ghc.findMutualFollowers(context.Background(), "someone", []gitHubFollowersResponse{{Login: "alice"}, {Login: "bob"}}, tc.following)

			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, want error %v", err, tc.wantErr)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("mutual followers = %v, want %v", got, tc.want)
			}
			if requests != tc.wantRequests {
				t.Errorf("sent %d requests, want %d", requests, tc.wantRequests)
			}
		})
	}
}
