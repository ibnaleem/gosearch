package gravatar

import (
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

type gravatarClient struct {
	fileWriter *file.FileWriter
	out        io.Writer
	httpClient *http.Client
}

var errGravatarUserNotFound = errors.New("gravatar: user not found")

type gravatarResponse struct {
	Entry []gravatarUser `json:"entry"`
}

type gravatarUser struct {
	EmailHash         string                 `json:"hash"`
	Username          string                 `json:"requestHash"`
	PreferredUsername string                 `json:"preferredUsername"`
	DisplayName       string                 `json:"displayName"`
	AboutMe           string                 `json:"aboutMe"`
	Emails            []gravatarUserEmails   `json:"emails"`
	Accounts          []gravatarUserAccounts `json:"accounts"`
}

type gravatarUserEmails struct {
	Email string `json:"value"`
}

type gravatarUserAccounts struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Name     string `json:"name"`
}

func NewGravatarClient(out io.Writer, fileWriter *file.FileWriter) modules.Module {
	httpClient := config.NewHTTPClient()

	return &gravatarClient{
		fileWriter: fileWriter,
		out:        out,
		httpClient: httpClient,
	}
}

func (gc *gravatarClient) Name() string {
	return "Gravatar"
}

func (gc *gravatarClient) Search(ctx context.Context, query string) (*modules.Result, error) {
	theme.Cyanf("[*] Searching %s on Gravatar...", query).Fprintln(gc.out)

	response, err := gc.buildRequest(ctx, query)
	if err != nil {
		if errors.Is(err, errGravatarUserNotFound) {
			theme.Redf("[-] No Gravatar profile found for %s", query).Fprintln(gc.out)
			return nil, nil
		}

		return nil, err
	}

	var buffer strings.Builder

	for index, entry := range response.Entry {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}

		modules.Say(gc.out, &buffer, "[+] Gravatar username found: %s", entry.Username)

		if entry.DisplayName != "" {
			modules.Say(gc.out, &buffer, ":: %03d :: %-18s : %s", index+1, "Display name", entry.DisplayName)
		}

		if entry.PreferredUsername != "" && entry.Username != entry.PreferredUsername {
			modules.Say(gc.out, &buffer, "          %-18s : %s", "Preferred username", entry.PreferredUsername)
		}

		if entry.AboutMe != "" {
			modules.Say(gc.out, &buffer, "          %-18s : %s", "About Me", entry.AboutMe)
		}

		if len(entry.Emails) == 0 {
			modules.Say(gc.out, &buffer, "          %-18s : %s", "SHA256 Email Hash", entry.EmailHash)
			modules.Say(gc.out, &buffer, "          Hashcat command to crack this hash:")
			modules.Say(gc.out, &buffer, "          hashcat -m 1400 -a 0 %s facebook-firstnames.txt -r rules/MISC/emails-combined.rule --bitmap-max 28", entry.EmailHash)
			modules.Say(gc.out, &buffer, "          Hashcat rules can be found @ https://github.com/ibnaleem/rules")
			modules.Say(gc.out, &buffer, "          Wordlists can be found @ https://weakpass.com/wordlists?name=name")
			modules.Say(gc.out, &buffer, "          You could also submit this hash to Hashmob.net if you cannot crack it")
		}

		if len(entry.Emails) > 0 {
			modules.Say(gc.out, &buffer, "[+] Email(s) found for %s:", entry.Username)
			for _, email := range entry.Emails {
				modules.Say(gc.out, &buffer, "          %s", email.Email)
			}
		}

		if len(entry.Accounts) == 0 {
			continue
		}

		modules.Say(gc.out, &buffer, "[+] Account(s) found for %s:", entry.Username)
		for _, account := range entry.Accounts {
			modules.Say(gc.out, &buffer, "          %-11s : %s", "Platform", account.Name)
			modules.Say(gc.out, &buffer, "          %-11s : %s", "Account URL", account.URL)
			modules.Say(gc.out, &buffer, "          %-11s : %s", "Username", account.Username)
		}
	}

	if err := gc.fileWriter.Write(query, buffer.String()); err != nil {
		theme.Redf("[!] Could not write output file: %v", err).Fprintln(gc.out)
	}

	result := modules.Result{
		Module:  gc.Name(),
		Summary: fmt.Sprintf("%d profile(s) found", len(response.Entry)),
	}

	return &result, nil
}

func (gc *gravatarClient) buildRequest(ctx context.Context, query string) (*gravatarResponse, error) {
	// The username comes from user input and becomes a path segment, so it is
	// path-escaped: unescaped, "foo#bar" or "foo?bar" would cut the path short
	// at the fragment/query, "a/b" would request a different path, and "100%"
	// would fail to parse as a URL at all.
	endpoint := fmt.Sprintf("https://gravatar.com/%s.json", url.PathEscape(query))

	response, err := modules.FetchJSON[gravatarResponse](ctx, gc.httpClient, endpoint, nil)
	if errors.Is(err, modules.ErrNotFound) {
		return nil, errGravatarUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%s(buildRequest): %w", gc.Name(), err)
	}

	return response, nil
}
