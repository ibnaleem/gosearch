package vantaprism

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/ibnaleem/gosearch/internal/config"
	"github.com/ibnaleem/gosearch/internal/file"
	"github.com/ibnaleem/gosearch/internal/modules"
	"github.com/ibnaleem/gosearch/internal/theme"
)

// pageSize caps the machines shown, to keep the output short. One request is
// made per run; when there are more, the count is shown as "25+".
const pageSize = 25

type vantaPrismClient struct {
	fileWriter *file.FileWriter
	out        io.Writer
	httpClient *http.Client
	baseURL    string
}

type vantaPrismResponse struct {
	Data       vantaPrismData `json:"data"`
	NextCursor *string        `json:"nextCursor"`
}

type vantaPrismData struct {
	Machines []machine `json:"machines"`
}

type machine struct {
	DateCompromised string   `json:"date_compromised"`
	StealerFamily   string   `json:"stealer_family"`
	OperatingSystem string   `json:"os"`
	Country         string   `json:"country"`
	IP              string   `json:"ip"`
	Credentials     int      `json:"credentials"`
	Services        int      `json:"services"`
	TopLogins       []string `json:"top_logins"`
}

func NewVantaPrismClient(out io.Writer, fileWriter *file.FileWriter) modules.Module {
	return &vantaPrismClient{
		fileWriter: fileWriter,
		out:        out,
		httpClient: config.NewHTTPClient(),
		baseURL:    "https://api.vantaprism.io/v1/osint/username",
	}
}

func (vpc *vantaPrismClient) Name() string {
	return "VantaPrism"
}

func (vpc *vantaPrismClient) Search(ctx context.Context, query string) (*modules.Result, error) {
	theme.Cyanf("[*] Searching %s on VantaPrism...", query).Fprintln(vpc.out)

	response, err := vpc.buildRequest(ctx, query)
	if err != nil {
		// The free API is limited per IP. Hitting the limit is a skip, not a failure.
		if errors.Is(err, modules.ErrRateLimited) {
			theme.Yellow("[*] VantaPrism rate limit reached, skipping.").Fprintln(vpc.out)
			return nil, modules.ErrSkipped
		}
		return nil, err
	}

	// An empty list means no infections; a missing or null one is a broken response.
	machines := response.Data.Machines
	if machines == nil {
		return nil, fmt.Errorf("%s(Search): unexpected response", vpc.Name())
	}
	if len(machines) == 0 {
		theme.Redf("[-] No VantaPrism infections found for %s", query).Fprintln(vpc.out)
		return nil, nil
	}

	more := response.NextCursor != nil
	if len(machines) > pageSize {
		machines = machines[:pageSize]
		more = true
	}

	count := fmt.Sprintf("%d", len(machines))
	if more {
		count += "+"
	}

	var buffer strings.Builder

	theme.Greenf("[+] Found %s info-stealer infection(s) for %s:", count, query).Fprintln(vpc.out)
	fmt.Fprintf(&buffer, "[+] Found %s info-stealer infection(s) for %s:\n", count, query)

	for index, entry := range machines {
		lines := []string{
			fmt.Sprintf(":: %03d :: %-18s : %s", index+1, "Stealer Family", cmp.Or(entry.StealerFamily, "Unknown")),
			fmt.Sprintf("          %-18s : %s", "Date Compromised", cmp.Or(entry.DateCompromised, "Unknown")),
			fmt.Sprintf("          %-18s : %s", "Operating System", cmp.Or(entry.OperatingSystem, "Unknown")),
			fmt.Sprintf("          %-18s : %s", "Country", cmp.Or(entry.Country, "Unknown")),
			fmt.Sprintf("          %-18s : %s", "IP", cmp.Or(entry.IP, "Unknown")),
			fmt.Sprintf("          %-18s : %d", "Saved Logins", entry.Credentials),
			fmt.Sprintf("          %-18s : %d", "Services", entry.Services),
			fmt.Sprintf("          %-18s : %s", "Top Logins", cmp.Or(strings.Join(entry.TopLogins, ", "), "Unknown")),
		}

		for _, line := range lines {
			theme.Greenf("%s", line).Fprintln(vpc.out)
			fmt.Fprintln(&buffer, line)
		}
	}

	if err := vpc.fileWriter.Write(query, buffer.String()); err != nil {
		theme.Redf("[!] Could not write output file: %v", err).Fprintln(vpc.out)
	}

	return &modules.Result{
		Module:  vpc.Name(),
		Summary: fmt.Sprintf("%s infection(s) found", count),
	}, nil
}

func (vpc *vantaPrismClient) buildRequest(ctx context.Context, query string) (*vantaPrismResponse, error) {
	endpoint := fmt.Sprintf("%s?value=%s&limit=%d", vpc.baseURL, url.QueryEscape(query), pageSize)

	response, err := modules.FetchJSON[vantaPrismResponse](ctx, vpc.httpClient, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%s(buildRequest): %w", vpc.Name(), err)
	}

	return response, nil
}
