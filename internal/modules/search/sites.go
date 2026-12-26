package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/ibnaleem/gosearch/internal/config"
	"github.com/ibnaleem/gosearch/internal/modules"
	"github.com/ibnaleem/gosearch/internal/theme"
)

const sitesURL = "https://raw.githubusercontent.com/ibnaleem/gosearch/refs/heads/main/data.json"

// sitesTimeout caps the download, which holds up every scan
const sitesTimeout = 15 * time.Second

// LoadSites returns the site list that every scan in a run shares. It downloads
// the current list, so installed versions get site updates, and falls back to
// data.json in the current directory, then to builtIn, the copy in the binary.
func LoadSites(ctx context.Context, out io.Writer, builtIn []byte) ([]website, error) {
	return loadSites(ctx, out, config.NewPublicHTTPClient(), builtIn)
}

func loadSites(ctx context.Context, out io.Writer, httpClient *http.Client, builtIn []byte) ([]website, error) {
	defer httpClient.CloseIdleConnections()

	sites, err := downloadSites(ctx, httpClient)
	if err == nil {
		return sites, nil
	}

	if body, readErr := os.ReadFile("data.json"); readErr == nil {
		sites, decodeErr := decodeSites(body)
		if decodeErr == nil {
			theme.Yellowf("[!] Failed to download data.json (%v), using local copy instead...", err).Fprintln(out)
			return sites, nil
		}
		theme.Yellowf("[!] Ignoring the local data.json: %v", decodeErr).Fprintln(out)
	}

	theme.Yellowf("[!] Failed to download data.json (%v), using built-in copy instead...", err).Fprintln(out)
	return decodeSites(builtIn)
}

func downloadSites(ctx context.Context, httpClient *http.Client) ([]website, error) {
	ctx, cancel := context.WithTimeout(ctx, sitesTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, sitesURL, nil)
	if err != nil {
		return nil, err
	}

	response, err := httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}

	body, err := modules.ReadBody(response.Body, modules.MaxBodyBytes)
	if err != nil {
		return nil, err
	}

	return decodeSites(body)
}

func decodeSites(body []byte) ([]website, error) {
	var list struct {
		Websites []website `json:"websites"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode data.json: %w", err)
	}

	if len(list.Websites) == 0 {
		return nil, errors.New("data.json lists no sites")
	}

	return list.Websites, nil
}
