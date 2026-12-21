package darkeye

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ibnaleem/gosearch/internal/file"
	"github.com/ibnaleem/gosearch/internal/modules"
)

const emptyBreachHouse = `{"ransomware":{"total":0,"results":[]},"breaches":{"total":0,"results":[]},"leads":{"total":0,"results":[]},"stealers":{"total":0,"results":[]}}`

// fakeAPI stands in for both products on one httptest server, so no test
// touches the live services.
type fakeAPI struct {
	hibr, bh http.HandlerFunc

	mu   sync.Mutex
	sent []string // "<product> <request URI> <Authorization>"
}

func respond(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// requests returns what one product received, in order.
func (api *fakeAPI) requests(product string) []string {
	api.mu.Lock()
	defer api.mu.Unlock()

	var got []string
	for _, s := range api.sent {
		if rest, ok := strings.CutPrefix(s, product+" "); ok {
			got = append(got, rest)
		}
	}

	return got
}

// newClient builds the real client against a fake API. Keys are set per
// product; the handlers default to an empty answer.
func newClient(t *testing.T, api *fakeAPI, hibrKey, bhKey string) (*darkEyeClient, *bytes.Buffer, string) {
	t.Helper()

	if api.hibr == nil {
		api.hibr = respond(http.StatusOK, `{"success":true,"results":[],"pagination":{"has_next":false}}`)
	}
	if api.bh == nil {
		api.bh = respond(http.StatusOK, emptyBreachHouse)
	}

	mux := http.NewServeMux()
	for product, handler := range map[string]*http.HandlerFunc{"hibr": &api.hibr, "bh": &api.bh} {
		mux.HandleFunc("/"+product+"/", func(w http.ResponseWriter, r *http.Request) {
			api.mu.Lock()
			api.sent = append(api.sent, product+" "+r.RequestURI+" "+r.Header.Get("Authorization"))
			api.mu.Unlock()
			(*handler)(w, r)
		})
	}

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	var out bytes.Buffer
	dir := t.TempDir()

	dec := NewDarkEyeClient(&out, file.NewFileWriter(dir), hibrKey, bhKey).(*darkEyeClient)
	dec.hibrURL = server.URL + "/hibr/api/metadata"
	dec.breachHouseURL = server.URL + "/bh/api/v1/search"

	return dec, &out, dir
}

func TestSearchBothProducts(t *testing.T) {
	api := &fakeAPI{
		hibr: func(w http.ResponseWriter, r *http.Request) {
			item := `{"id_source":"11","post_title":"Acme Corp","website":"acme.example","group_name":"lockers","country":"US","discovered":"2025-03-04 10:00:00.000000"}`
			if r.URL.Query().Get("dataset") == "breach" {
				item = `{"id_source":"12","post_title":"Beta Inc"}`
			}
			respond(http.StatusOK, `{"success":true,"results":[`+item+`],"pagination":{"has_next":false}}`)(w, r)
		},
		bh: respond(http.StatusOK, `{
			"ransomware":{"total":1,"results":[{"id":42,"post_title":"Exact bob@gmail.com leak","group_name":"gang"}]},
			"breaches":{"total":2,"results":[{"id":"ab12","name":"Other","meta_description":"rob.bob@gmail.com"},{"id":"cd34","name":"Real","website":"x.example","meta_description":"mail BOB@gmail.com."}]},
			"leads":{"total":0,"results":[]},
			"stealers":{"total":0,"results":[]}}`),
	}
	dec, out, dir := newClient(t, api, "hibr-key", "bh-key")

	result, err := dec.Search(context.Background(), "bob")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if result == nil || !strings.Contains(result.Summary, "record(s) found") {
		t.Fatalf("result = %+v", result)
	}

	// HIBR: the username and 5 emails in both datasets, then BH: 5 emails;
	// each with its own key
	hibr, bh := api.requests("hibr"), api.requests("bh")
	if len(hibr) != 12 || len(bh) != 5 {
		t.Fatalf("requests: hibr %d, bh %d, want 12 and 5", len(hibr), len(bh))
	}
	if !strings.HasPrefix(hibr[0], "/hibr/api/metadata/username/bob/1?dataset=ransomware ") || !strings.HasSuffix(hibr[0], " Bearer hibr-key") {
		t.Errorf("first HIBR request = %q", hibr[0])
	}
	if !strings.HasPrefix(hibr[1], "/hibr/api/metadata/username/bob/1?dataset=breach ") {
		t.Errorf("second HIBR request = %q", hibr[1])
	}
	if !strings.Contains(bh[0], "q=bob%40gmail.com") || !strings.HasSuffix(bh[0], " Bearer bh-key") {
		t.Errorf("first BH request = %q", bh[0])
	}

	files, _ := filepath.Glob(filepath.Join(dir, "bob_*.txt"))
	if len(files) != 1 {
		t.Fatalf("report files = %v, want one", files)
	}
	saved, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Product:  HaveIBeenRansom", "Category: ransomware", "Category: breach", "Product:  Breach House", "Title:    Exact bob@gmail.com leak", "Title:    Real", "ID:       42", "Date:     2025-03-04"} {
		if !strings.Contains(string(saved), want) {
			t.Errorf("saved output lacks %q", want)
		}
	}
	// rob.bob@gmail.com is another address
	if strings.Contains(string(saved), "Other") {
		t.Error("a record for a different address was kept")
	}
	if !strings.Contains(out.String(), "Found") {
		t.Errorf("nothing printed: %q", out.String())
	}
}

func TestSearchSkipsProductWithoutKey(t *testing.T) {
	api := &fakeAPI{}
	dec, out, _ := newClient(t, api, "", "bh-key")

	if _, err := dec.Search(context.Background(), "bob"); err != nil {
		t.Fatal(err)
	}
	if len(api.requests("hibr")) != 0 || len(api.requests("bh")) != 5 {
		t.Errorf("requests: hibr %v, bh %v", api.requests("hibr"), api.requests("bh"))
	}
	if !strings.Contains(out.String(), "DARKEYE_HIBR_API_KEY not set") {
		t.Errorf("no skip notice: %q", out.String())
	}

	api = &fakeAPI{}
	dec, _, _ = newClient(t, api, "", "")
	if result, err := dec.Search(context.Background(), "bob"); result != nil || !errors.Is(err, modules.ErrSkipped) || len(api.sent) != 0 {
		t.Errorf("without keys: result %v, err %v, requests %v", result, err, api.sent)
	}
}

func TestSearchEmptyQuery(t *testing.T) {
	dec, _, _ := newClient(t, &fakeAPI{}, "k", "k")
	if _, err := dec.Search(context.Background(), ""); err == nil {
		t.Fatal("empty query accepted")
	}
}

func TestHyphenatedUsernameOnlySearchesHIBRByEmail(t *testing.T) {
	api := &fakeAPI{}
	dec, _, _ := newClient(t, api, "k", "")

	if _, err := dec.Search(context.Background(), "a-b"); err != nil {
		t.Fatal(err)
	}
	for _, request := range api.requests("hibr") {
		if strings.Contains(request, "/username/") {
			t.Errorf("hyphenated username searched as username: %q", request)
		}
	}
	if len(api.requests("hibr")) != 10 {
		t.Errorf("hibr requests = %v, want the 5 emails in both datasets", api.requests("hibr"))
	}
}

func TestHIBRPagination(t *testing.T) {
	// every page says there is a next one: reading stops at maxHIBRPages in
	// each dataset
	api := &fakeAPI{hibr: func(w http.ResponseWriter, r *http.Request) {
		id := "1"
		if strings.HasSuffix(r.URL.Path, "/2") {
			id = "2"
		}
		respond(http.StatusOK, `{"success":true,"results":[{"id_source":"`+id+`","post_title":"T"},{"id_source":"1","post_title":"T"}],"pagination":{"has_next":true}}`)(w, r)
	}}
	dec, _, _ := newClient(t, api, "k", "")

	records, truncated, err := dec.searchHaveIBeenRansom(context.Background(), probe{"email", "bob@gmail.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !truncated || len(api.requests("hibr")) != 2*maxHIBRPages {
		t.Errorf("truncated %v after %d requests", truncated, len(api.requests("hibr")))
	}
	// everything read, 2 listings per page; run drops the repeats
	if len(records) != 4*maxHIBRPages || records[0].Category != "ransomware" || records[len(records)-1].Category != "breach" {
		t.Errorf("records = %+v, want the ransomware pages then the breach pages", records)
	}
	if !strings.Contains(api.requests("hibr")[1], "/email/bob@gmail.com/2?dataset=ransomware ") {
		t.Errorf("second page request = %q", api.requests("hibr")[1])
	}
}

func TestListingFoundByManyTermsCountsOnce(t *testing.T) {
	// the same listing comes back for the username and every email
	api := &fakeAPI{hibr: respond(http.StatusOK, `{"success":true,"results":[{"id_source":"7","post_title":"Acme"}],"pagination":{"has_next":false}}`)}
	dec, out, _ := newClient(t, api, "k", "")

	result, err := dec.Search(context.Background(), "bob")
	if err != nil {
		t.Fatal(err)
	}
	// one per dataset, as the category differs
	if result == nil || result.Summary != "2 record(s) found" {
		t.Fatalf("result = %+v", result)
	}
	if n := strings.Count(out.String(), "[+] Found"); n != 1 {
		t.Errorf("records printed %d times, want once:\n%s", n, out.String())
	}
	if !strings.Contains(out.String(), "already listed above") {
		t.Errorf("repeat not noted: %q", out.String())
	}
	// leakcheck prints the generated emails already
	if strings.Contains(out.String(), "Generated common email addresses") {
		t.Error("generated emails printed")
	}
}

func TestOneProductFailingKeepsTheOther(t *testing.T) {
	api := &fakeAPI{
		hibr: respond(http.StatusUnauthorized, `{"error":"invalid_token"}`),
		bh:   respond(http.StatusOK, strings.Replace(emptyBreachHouse, `"leads":{"total":0,"results":[]}`, `"leads":{"total":1,"results":[{"id":"l1","post_title":"bob@gmail.com listed"}]}`, 1)),
	}
	dec, out, _ := newClient(t, api, "bad", "ok")

	result, err := dec.Search(context.Background(), "bob")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if !strings.Contains(result.Summary, "1 record(s) found, 1 of 2 product(s) failed") {
		t.Errorf("summary = %q", result.Summary)
	}
	// the first rejected request stops HIBR: the same key fails every later one
	if len(api.requests("hibr")) != 1 {
		t.Errorf("hibr requests = %d, want 1", len(api.requests("hibr")))
	}
	if !strings.Contains(out.String(), "lookup failed") {
		t.Errorf("no failure printed: %q", out.String())
	}
}

func TestEveryProductFailingIsAnError(t *testing.T) {
	api := &fakeAPI{hibr: respond(http.StatusInternalServerError, ``), bh: respond(http.StatusInternalServerError, ``)}
	dec, _, _ := newClient(t, api, "a", "b")

	if result, err := dec.Search(context.Background(), "bob"); err == nil || result != nil {
		t.Fatalf("result %v, err %v, want an error", result, err)
	}
}

func TestUnexpectedShapesAreErrors(t *testing.T) {
	tests := map[string]struct{ hibr, bh string }{
		"HIBR success false":   {hibr: `{"success":false,"results":[]}`},
		"HIBR not an object":   {hibr: `[]`},
		"BH section is a list": {bh: `{"ransomware":[],"breaches":[],"leads":[],"stealers":[]}`},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			api := &fakeAPI{}
			if tt.hibr != "" {
				api.hibr = respond(http.StatusOK, tt.hibr)
			}
			if tt.bh != "" {
				api.bh = respond(http.StatusOK, tt.bh)
			}
			dec, _, _ := newClient(t, api, "k", "k")
			p := probe{"email", "bob@gmail.com"}

			var err error
			if tt.hibr != "" {
				_, _, err = dec.searchHaveIBeenRansom(context.Background(), p)
			} else {
				_, _, err = dec.searchBreachHouse(context.Background(), p)
			}
			if err == nil {
				t.Fatal("unexpected shape accepted")
			}
		})
	}
}

func TestBreachHouseTruncated(t *testing.T) {
	api := &fakeAPI{bh: respond(http.StatusOK, strings.Replace(emptyBreachHouse, `"stealers":{"total":0`, `"stealers":{"total":99`, 1))}
	dec, _, _ := newClient(t, api, "", "k")

	_, truncated, err := dec.searchBreachHouse(context.Background(), probe{"email", "bob@gmail.com"})
	if err != nil || !truncated {
		t.Errorf("truncated %v, err %v", truncated, err)
	}
}

func TestMentions(t *testing.T) {
	const email = "bob@gmail.com"

	tests := []struct {
		field string
		want  bool
	}{
		{"bob@gmail.com", true},
		{"BOB@GMAIL.COM", true},
		{"contact bob@gmail.com for details", true},
		{"write to bob@gmail.com.", true},
		{"<bob@gmail.com>", true},
		{"https://example.com/bob@gmail.com", true},
		{"xbob@gmail.com and bob@gmail.com", true},
		{"rob.bob@gmail.com", false},
		{"a+bob@gmail.com", false},
		{"o'bob@gmail.com", false},
		{"bob@gmail.com.au", false},
		{"bob@gmail.community", false},
		{"bob@gmail.com@x", false},
		{"bobby@gmail.com", false},
		{"gmail.com", false},
		{"", false},
	}

	for _, tt := range tests {
		if got := mentions(email, tt.field); got != tt.want {
			t.Errorf("mentions(%q, %q) = %v, want %v", email, tt.field, got, tt.want)
		}
	}
}

func TestRecordKey(t *testing.T) {
	a := record{Product: "P", Category: "c", ID: "1", Title: "x"}
	b := record{Product: "P", Category: "c", ID: "1", Title: "y"}
	if a.key() != b.key() {
		t.Error("records with the same id have different keys")
	}
	if (record{Product: "P", Title: "x"}).key() == (record{Product: "P", Title: "y"}).key() {
		t.Error("id-less records with different titles share a key")
	}
}
