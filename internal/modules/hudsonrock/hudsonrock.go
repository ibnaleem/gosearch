package hudsonrock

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

type hudsonRockClient struct {
	fileWriter *file.FileWriter
	out        io.Writer
	httpClient *http.Client
}

type hudsonRockResponse struct {
	Message  string    `json:"message"`
	Stealers []stealer `json:"stealers"`
}

type stealer struct {
	TotalCorporateServices int      `json:"total_corporate_services"`
	TotalUserServices      int      `json:"total_user_services"`
	DateCompromised        string   `json:"date_compromised"`
	StealerFamily          string   `json:"stealer_family"`
	ComputerName           string   `json:"computer_name"`
	OperatingSystem        string   `json:"operating_system"`
	MalwarePath            string   `json:"malware_path"`
	Antiviruses            any      `json:"antiviruses"`
	IP                     string   `json:"ip"`
	TopPasswords           []string `json:"top_passwords"`
	TopLogins              []string `json:"top_logins"`
}

func NewHudsonRockClient(out io.Writer, fileWriter *file.FileWriter) modules.Module {
	httpClient := config.NewHTTPClient()

	return &hudsonRockClient{
		fileWriter: fileWriter,
		out:        out,
		httpClient: httpClient,
	}
}

func (hrc *hudsonRockClient) Name() string {
	return "HudsonRock"
}

func (hrc *hudsonRockClient) Search(ctx context.Context, query string) (*modules.Result, error) {
	theme.Cyanf("[*] Searching %s on HudsonRock...", query).Fprintln(hrc.out)

	response, err := hrc.buildRequest(ctx, query)
	if err != nil {
		return nil, err
	}

	if len(response.Stealers) == 0 {
		theme.Redf("[-] No HudsonRock profile found for %s", query).Fprintln(hrc.out)
		return nil, nil
	}

	var buffer strings.Builder

	modules.Say(hrc.out, &buffer, "[+] Found %d info-stealer infection(s) for %s:", len(response.Stealers), query)

	for index, entry := range response.Stealers {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}

		modules.Say(hrc.out, &buffer, ":: %03d :: %-18s : %s", index+1, "Stealer Family", entry.StealerFamily)
		modules.Say(hrc.out, &buffer, "          %-18s : %s", "Date Compromised", entry.DateCompromised)
		modules.Say(hrc.out, &buffer, "          %-18s : %s", "Computer Name", entry.ComputerName)
		modules.Say(hrc.out, &buffer, "          %-18s : %s", "Operating System", entry.OperatingSystem)
		modules.Say(hrc.out, &buffer, "          %-18s : %s", "IP", entry.IP)
		modules.Say(hrc.out, &buffer, "          %-18s : %s", "Malware Path", strings.TrimSpace(entry.MalwarePath))
		modules.Say(hrc.out, &buffer, "          %-18s : %v", "Antiviruses", entry.Antiviruses)
		modules.Say(hrc.out, &buffer, "          %-18s : %d", "Corporate Services", entry.TotalCorporateServices)
		modules.Say(hrc.out, &buffer, "          %-18s : %d", "User Services", entry.TotalUserServices)
		modules.Say(hrc.out, &buffer, "          %-18s : %s", "Top Passwords", strings.Join(entry.TopPasswords, ", "))
		modules.Say(hrc.out, &buffer, "          %-18s : %s", "Top Logins", strings.Join(entry.TopLogins, ", "))
	}

	if err := hrc.fileWriter.Write(query, buffer.String()); err != nil {
		theme.Redf("[!] Could not write output file: %v", err).Fprintln(hrc.out)
	}

	result := modules.Result{
		Module:  hrc.Name(),
		Summary: fmt.Sprintf("%d infection(s) found", len(response.Stealers)),
	}

	return &result, nil
}

func (hrc *hudsonRockClient) buildRequest(ctx context.Context, query string) (*hudsonRockResponse, error) {
	endpoint := fmt.Sprintf("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username=%s", url.QueryEscape(query))

	response, err := modules.FetchJSON[hudsonRockResponse](ctx, hrc.httpClient, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%s(buildRequest): %w", hrc.Name(), err)
	}

	return response, nil
}
