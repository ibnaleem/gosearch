package darkeye

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/ibnaleem/gosearch/internal/modules"
	"github.com/ibnaleem/gosearch/internal/theme"
)

// maxHIBRPages is how many 20-record pages are read per term and dataset. It
// bounds the requests of a run: 6 terms (the username and 5 emails) x 2
// datasets x 2 pages = 24.
const maxHIBRPages = 2

// hibrDatasets are the metadata search's dataset filters. The response doesn't
// say which dataset a listing belongs to, so each one is searched on its own
// and its name is the category printed.
var hibrDatasets = []string{"ransomware", "breach"}

// hibrResponse is one page of a metadata search, as documented at
// https://haveibeenransom.com/api.
type hibrResponse struct {
	Success    bool       `json:"success"`
	Results    []hibrItem `json:"results"`
	Pagination struct {
		HasNext bool `json:"has_next"`
	} `json:"pagination"`
}

type hibrItem struct {
	IDSource   string `json:"id_source"`
	PostTitle  string `json:"post_title"`
	Website    string `json:"website"`
	GroupName  string `json:"group_name"`
	Country    string `json:"country"`
	Discovered string `json:"discovered"`
}

// hibrProbes is the username and its emails. HaveIBeenRansom's username search
// splits a term at "-" and matches listings that hold only part of it, so a
// hyphenated username is only looked up through its emails, which are matched
// whole.
func (dec *darkEyeClient) hibrProbes(query string, emails []string) []probe {
	if strings.Contains(query, "-") {
		theme.Yellow("[*] ", query, " contains \"-\", so HaveIBeenRansom is only searched with its email addresses.").Fprintln(dec.out)
		return emailProbes(query, emails)
	}

	return append([]probe{{field: "username", term: query}}, emailProbes(query, emails)...)
}

// searchHaveIBeenRansom reads the listing metadata for one term in every
// dataset. Only the metadata endpoint is called, never the ones that return
// leaked records.
func (dec *darkEyeClient) searchHaveIBeenRansom(ctx context.Context, p probe) ([]record, bool, error) {
	var (
		records   []record
		truncated bool
	)

	for _, dataset := range hibrDatasets {
		found, more, err := dec.searchHIBRDataset(ctx, p, dataset)
		records = append(records, found...)
		truncated = truncated || more
		if err != nil {
			return records, truncated, err
		}
	}

	return records, truncated, nil
}

// searchHIBRDataset reads up to maxHIBRPages pages of one dataset. It returns
// the listings read before any failure and whether more pages exist than were
// read.
func (dec *darkEyeClient) searchHIBRDataset(ctx context.Context, p probe, dataset string) ([]record, bool, error) {
	base := dec.hibrURL + "/" + p.field + "/" + url.PathEscape(p.term)

	var records []record

	for page := 1; page <= maxHIBRPages; page++ {
		endpoint := fmt.Sprintf("%s/%d?dataset=%s", base, page, dataset)

		response, err := modules.FetchJSON[hibrResponse](ctx, dec.httpClient, endpoint, bearer(dec.hibrKey))
		if err != nil {
			return records, false, fmt.Errorf("%s(searchHaveIBeenRansom): %w", dec.Name(), err)
		}

		if !response.Success {
			return records, false, fmt.Errorf("%s(searchHaveIBeenRansom): response is not a success", dec.Name())
		}

		for _, item := range response.Results {
			records = append(records, record{
				Product:  "HaveIBeenRansom",
				Category: dataset,
				ID:       item.IDSource,
				Title:    item.PostTitle,
				Website:  item.Website,
				Group:    item.GroupName,
				Country:  item.Country,
				Date:     day(item.Discovered),
			})
		}

		if !response.Pagination.HasNext {
			return records, false, nil
		}
	}

	return records, true, nil
}
