package darkeye

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/ibnaleem/gosearch/internal/config"
	"github.com/ibnaleem/gosearch/internal/file"
	"github.com/ibnaleem/gosearch/internal/modules"
	"github.com/ibnaleem/gosearch/internal/theme"
)

type darkEyeClient struct {
	fileWriter     *file.FileWriter
	out            io.Writer
	httpClient     *http.Client
	hibrKey        string
	breachHouseKey string
	hibrURL        string
	breachHouseURL string
}

// probe is one term to look up and, for HaveIBeenRansom, the field to search
// it in ("username" or "email").
type probe struct {
	field string
	term  string
}

// product is one DarkEye API: its key, the terms it is sent and how one term
// is searched. search returns the records found and whether more exist than
// were read.
type product struct {
	name   string
	envVar string
	key    string
	probes func(query string, emails []string) []probe
	search func(ctx context.Context, p probe) ([]record, bool, error)
}

// record is the listing metadata of one hit: where it came from and what the
// listing says, never leaked content.
type record struct {
	Product  string
	Category string
	ID       string
	Title    string
	Website  string
	Group    string
	Country  string
	Date     string
}

// key identifies a record, so the same listing found twice is shown once.
func (r record) key() string {
	if r.ID != "" {
		return r.Product + "\x00" + r.Category + "\x00" + r.ID
	}

	return strings.Join([]string{r.Product, r.Category, r.Title, r.Website, r.Date}, "\x00")
}

// add appends rec to records unless the same listing is already there.
func add(records []record, seen map[string]bool, rec record) []record {
	if seen[rec.key()] {
		return records
	}
	seen[rec.key()] = true

	return append(records, rec)
}

func NewDarkEyeClient(out io.Writer, fileWriter *file.FileWriter, hibrKey, breachHouseKey string) modules.Module {
	return &darkEyeClient{
		fileWriter:     fileWriter,
		out:            out,
		httpClient:     config.NewHTTPClient(),
		hibrKey:        hibrKey,
		breachHouseKey: breachHouseKey,
		hibrURL:        "https://haveibeenransom.com/api/metadata",
		breachHouseURL: "https://breach.house/api/v1/search",
	}
}

func (dec *darkEyeClient) Name() string {
	return "DarkEye"
}

// Search looks the username and the common emails built from it up in every
// product that has an API key. One product failing doesn't discard what the
// other found.
func (dec *darkEyeClient) Search(ctx context.Context, query string) (*modules.Result, error) {
	if query == "" {
		return nil, errors.New("empty search query")
	}

	products := []product{
		{"HaveIBeenRansom", "DARKEYE_HIBR_API_KEY", dec.hibrKey, dec.hibrProbes, dec.searchHaveIBeenRansom},
		{"Breach House", "DARKEYE_BREACHHOUSE_API_KEY", dec.breachHouseKey, emailProbes, dec.searchBreachHouse},
	}

	var active []product
	for _, p := range products {
		if p.key == "" {
			theme.Yellow("[*] ", p.envVar, " not set, skipping ", p.name, ".").Fprintln(dec.out)
			continue
		}
		active = append(active, p)
	}

	if len(active) == 0 {
		return nil, nil
	}

	emails := modules.CommonEmails(query)

	fmt.Fprintln(dec.out, config.SEPERATOR)
	theme.Cyan("[*] Generated common email addresses for ", query, ":").Fprintln(dec.out)
	for _, email := range emails {
		theme.Greenf(":: %s", email).Fprintln(dec.out)
	}

	var (
		total    int
		failures []string
	)

	for _, p := range active {
		found, err := dec.run(ctx, p, query, p.probes(query, emails))
		total += found
		if err != nil {
			failures = append(failures, err.Error())
		}
	}

	// a failed lookup is never reported as "nothing found"
	if len(failures) == len(active) && total == 0 {
		return nil, fmt.Errorf("%s(Search): every lookup failed: %s", dec.Name(), strings.Join(failures, "; "))
	}

	if total == 0 && len(failures) == 0 {
		theme.Redf("[-] No DarkEye records found for %s.", query).Fprintln(dec.out)
		return nil, nil
	}

	summary := fmt.Sprintf("%d record(s) found", total)
	if len(failures) > 0 {
		summary += fmt.Sprintf(", %d of %d product(s) failed", len(failures), len(active))
	}

	return &modules.Result{Module: dec.Name(), Summary: summary}, nil
}

func emailProbes(_ string, emails []string) []probe {
	probes := make([]probe, 0, len(emails))
	for _, email := range emails {
		probes = append(probes, probe{field: "email", term: email})
	}

	return probes
}

// run looks every probe up in one product and files the output under fileKey,
// so every term in a run lands in one report file. It stops at the first
// failure, because a rejected key or a rate limit fails every request after
// it too. Records read before a failure are still printed and filed.
func (dec *darkEyeClient) run(ctx context.Context, p product, fileKey string, probes []probe) (int, error) {
	total := 0

	for _, pr := range probes {
		if err := ctx.Err(); err != nil {
			return total, fmt.Errorf("%s(run): %w", dec.Name(), err)
		}

		theme.Cyan("[*] Searching ", pr.term, " on ", p.name, " for any records...").Fprintln(dec.out)

		records, truncated, err := p.search(ctx, pr)
		if len(records) > 0 {
			total += len(records)
			dec.report(p.name, fileKey, pr.term, records)
		} else if err == nil {
			theme.Redf("[-] No %s records found for %s.", p.name, pr.term).Fprintln(dec.out)
		}

		if err != nil {
			theme.Redf("[!] %s lookup failed for %s: %v", p.name, pr.term, err).Fprintln(dec.out)
			return total, err
		}

		if truncated {
			theme.Yellowf("[!] %s has more records for %s than were checked.", p.name, pr.term).Fprintln(dec.out)
		}
	}

	return total, nil
}

// report prints the records one term found and adds them to the report file.
func (dec *darkEyeClient) report(productName, fileKey, term string, records []record) {
	var buffer strings.Builder

	say := func(format string, args ...any) {
		theme.Greenf(format, args...).Fprintln(dec.out)
		fmt.Fprintf(&buffer, format+"\n", args...)
	}
	line := func(label, value string) {
		if value != "" {
			say("          %-9s %s", label, value)
		}
	}

	say("[+] Found %d %s record(s) for %s:", len(records), productName, term)
	for index, rec := range records {
		say(":: %03d :: %-9s %s", index+1, "Product:", rec.Product)
		line("Category:", rec.Category)
		line("Title:", rec.Title)
		line("Website:", rec.Website)
		line("Group:", rec.Group)
		line("Country:", rec.Country)
		line("Date:", rec.Date)
		line("ID:", rec.ID)
	}

	if err := dec.fileWriter.Write(fileKey, buffer.String()); err != nil {
		theme.Redf("[!] Could not write output file: %v", err).Fprintln(dec.out)
	}
}

// bearer is the Authorization header both APIs expect.
func bearer(key string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + key}
}

// day keeps the date part of a timestamp such as "2023-01-15 10:22:00.000000".
func day(timestamp string) string {
	return timestamp[:min(len(timestamp), 10)]
}
