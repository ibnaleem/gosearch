package darkradar

import (
	"context"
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

// defaultEndpoint is Dark Radar's free search API: no key, masked summary.
// Docs: https://darkradar.com/docs/free-api
const defaultEndpoint = "https://api.darkradar.com/api/data"

type darkRadarClient struct {
	fileWriter *file.FileWriter
	out        io.Writer
	httpClient *http.Client
	endpoint   string
}

type darkRadarResponse struct {
	Success bool          `json:"success"`
	Data    darkRadarData `json:"data"`
}

type darkRadarData struct {
	Found         bool   `json:"found"`
	LastSeen      string `json:"lastSeen"`
	Services      string `json:"services"`
	StealerFamily string `json:"stealerFamily"`
	Source        struct {
		Name    string `json:"name"`
		Details string `json:"details"`
	} `json:"source"`
}

func NewDarkRadarClient(out io.Writer, fileWriter *file.FileWriter) modules.Module {
	return &darkRadarClient{
		fileWriter: fileWriter,
		out:        out,
		httpClient: config.NewHTTPClient(),
		endpoint:   defaultEndpoint,
	}
}

func (drc *darkRadarClient) Name() string {
	return "DarkRadar"
}

func (drc *darkRadarClient) Search(ctx context.Context, query string) (*modules.Result, error) {
	theme.Cyanf("[*] Searching %s on Dark Radar...", query).Fprintln(drc.out)

	response, err := drc.buildRequest(ctx, query)
	if err != nil {
		return nil, err
	}

	data := response.Data
	if !data.Found {
		theme.Redf("[-] No Dark Radar infostealer record found for %s", query).Fprintln(drc.out)
		return nil, nil
	}

	lastSeen := valueOr(data.LastSeen, "unknown")
	family := valueOr(data.StealerFamily, "unknown")
	services := valueOr(data.Services, "unknown")

	var buffer strings.Builder

	theme.Greenf("[+] %s appears in infostealer logs (Dark Radar):", query).Fprintln(drc.out)
	theme.Greenf("          %-18s : %s", "Last Seen", lastSeen).Fprintln(drc.out)
	theme.Greenf("          %-18s : %s", "Stealer Family", family).Fprintln(drc.out)
	theme.Greenf("          %-18s : %s", "Saved Logins", services).Fprintln(drc.out)

	fmt.Fprintf(&buffer, "[+] %s appears in infostealer logs (Dark Radar):\n", query)
	fmt.Fprintf(&buffer, "          %-18s : %s\n", "Last Seen", lastSeen)
	fmt.Fprintf(&buffer, "          %-18s : %s\n", "Stealer Family", family)
	fmt.Fprintf(&buffer, "          %-18s : %s\n", "Saved Logins", services)

	if data.Source.Details != "" {
		theme.Greenf("          %-18s : %s", "Details", data.Source.Details).Fprintln(drc.out)
		fmt.Fprintf(&buffer, "          %-18s : %s\n", "Details", data.Source.Details)
	}

	if drc.fileWriter != nil {
		if err := drc.fileWriter.Write(query, buffer.String()); err != nil {
			theme.Redf("[!] Could not write output file: %v", err).Fprintln(drc.out)
		}
	}

	return &modules.Result{
		Module:  drc.Name(),
		Summary: fmt.Sprintf("found in infostealer logs (last seen %s)", lastSeen),
	}, nil
}

func (drc *darkRadarClient) buildRequest(ctx context.Context, query string) (*darkRadarResponse, error) {
	endpoint := fmt.Sprintf("%s?searchType=username&searchValue=%s", drc.endpoint, url.QueryEscape(query))

	response, err := modules.FetchJSON[darkRadarResponse](ctx, drc.httpClient, endpoint, map[string]string{
		"Accept-Language": "en",
	})
	if err != nil {
		return nil, fmt.Errorf("%s(buildRequest): %w", drc.Name(), err)
	}

	return response, nil
}

func valueOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
