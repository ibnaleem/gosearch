package darkeye

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/ibnaleem/gosearch/internal/modules"
)

// breachHouseLimit is how many results Breach House is asked for per source.
const breachHouseLimit = 25

// breachHouseResponse is the /search shape: one section per source.
type breachHouseResponse struct {
	Ransomware breachHouseSection `json:"ransomware"`
	Breaches   breachHouseSection `json:"breaches"`
	Leads      breachHouseSection `json:"leads"`
	Stealers   breachHouseSection `json:"stealers"`
}

type breachHouseSection struct {
	Total   int               `json:"total"`
	Results []breachHouseItem `json:"results"`
}

type breachHouseItem struct {
	// ID is a number for ransomware victims and a string for the other sources
	ID              json.RawMessage `json:"id"`
	PostTitle       string          `json:"post_title"`
	Name            string          `json:"name"`
	Website         string          `json:"website"`
	GroupName       string          `json:"group_name"`
	Country         string          `json:"country"`
	Discovered      string          `json:"discovered"`
	MetaDescription string          `json:"meta_description"`
}

// searchBreachHouse looks an email up. The search is free text over listing
// fields, so a record is kept only when the exact address appears in its
// post_title, name, website or meta_description.
func (dec *darkEyeClient) searchBreachHouse(ctx context.Context, p probe) ([]record, bool, error) {
	endpoint := fmt.Sprintf("%s?q=%s&limit=%d", dec.breachHouseURL, url.QueryEscape(p.term), breachHouseLimit)

	response, err := modules.FetchJSON[breachHouseResponse](ctx, dec.httpClient, endpoint, bearer(dec.breachHouseKey))
	if err != nil {
		return nil, false, fmt.Errorf("%s(searchBreachHouse): %w", dec.Name(), err)
	}

	sections := []struct {
		category string
		section  breachHouseSection
	}{
		{"ransomware", response.Ransomware},
		{"breach", response.Breaches},
		{"leads", response.Leads},
		{"stealer", response.Stealers},
	}

	var (
		records   []record
		truncated bool
	)

	seen := make(map[string]bool)

	for _, s := range sections {
		// more results matched than were returned, so a hit could be missing
		truncated = truncated || s.section.Total > len(s.section.Results)

		for _, item := range s.section.Results {
			if !mentions(p.term, item.PostTitle, item.Name, item.Website, item.MetaDescription) {
				continue
			}

			records = add(records, seen, record{
				Product:  "Breach House",
				Category: s.category,
				ID:       strings.Trim(string(item.ID), `"`),
				Title:    cmp.Or(item.PostTitle, item.Name),
				Website:  item.Website,
				Group:    item.GroupName,
				Country:  item.Country,
				Date:     day(item.Discovered),
			})
		}
	}

	return records, truncated, nil
}

// mentions reports whether the email appears as a whole address in any of the
// fields, ignoring case. "bob@gmail.com" is not in "rob.bob@gmail.com" or
// "bob@gmail.com.au", which are other addresses. A field is split on the
// characters that can't be part of an address.
func mentions(email string, fields ...string) bool {
	email = strings.ToLower(email)

	for _, field := range fields {
		words := strings.FieldsFunc(strings.ToLower(field), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(".@!#$%&'*+-^_`{|}~", r)
		})
		for i, word := range words {
			words[i] = strings.TrimRight(word, ".")
		}

		if slices.Contains(words, email) {
			return true
		}
	}

	return false
}
