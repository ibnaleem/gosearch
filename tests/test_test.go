package main

import (
	"net/http"
	"net/http/httptest"
	"os"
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
