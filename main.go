// Created by github.com/ibnaleem & contributors
// Contribute & support: github.com/ibnaleem/gosearch

package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/ibnaleem/gosearch/internal/config"
	"github.com/ibnaleem/gosearch/internal/file"
	"github.com/ibnaleem/gosearch/internal/modules"
	"github.com/ibnaleem/gosearch/internal/modules/breachdirectory"
	"github.com/ibnaleem/gosearch/internal/modules/darkeye"
	"github.com/ibnaleem/gosearch/internal/modules/github"
	"github.com/ibnaleem/gosearch/internal/modules/gravatar"
	"github.com/ibnaleem/gosearch/internal/modules/hudsonrock"
	"github.com/ibnaleem/gosearch/internal/modules/keybase"
	"github.com/ibnaleem/gosearch/internal/modules/leakcheck"
	"github.com/ibnaleem/gosearch/internal/modules/proxynova"
	"github.com/ibnaleem/gosearch/internal/modules/search"
	"github.com/ibnaleem/gosearch/internal/modules/vantaprism"
	"github.com/ibnaleem/gosearch/internal/modules/weakpass"
	"github.com/inancgumus/screen"
	"github.com/joho/godotenv"
)

// builtInSites is the site list used when it can't be downloaded
//
//go:embed data.json
var builtInSites []byte

type cliOptions struct {
	username              string
	filePath              string
	jobs                  int
	outputPath            string
	breachDirectoryAPIKey string
	timeout               time.Duration
	noFalsePositive       bool
}

func configureFlags(options *cliOptions, output io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet("gosearch", flag.ContinueOnError)
	flags.SetOutput(output)

	flags.StringVar(&options.username, "u", "", "Username to search")
	flags.StringVar(&options.username, "username", "", "Username to search")
	flags.StringVar(&options.filePath, "f", "", "File containing usernames")
	flags.StringVar(&options.filePath, "file", "", "File containing usernames")
	flags.IntVar(&options.jobs, "j", 1, "Concurrent usernames to scan")
	flags.IntVar(&options.jobs, "jobs", 1, "Concurrent usernames to scan")

	flags.StringVar(&options.outputPath, "o", ".", "Directory to save the output files")
	flags.StringVar(&options.outputPath, "output", ".", "Directory to save the output files")

	flags.StringVar(&options.breachDirectoryAPIKey, "bd", "", "Search Breach Directory with an API Key")
	flags.StringVar(&options.breachDirectoryAPIKey, "breach-directory", "", "Search Breach Directory with an API Key")

	flags.DurationVar(&options.timeout, "t", 0, "Timeout per username (e.g. 30s or 2m; default: no timeout)")
	flags.DurationVar(&options.timeout, "timeout", 0, "Timeout per username (e.g. 30s or 2m; default: no timeout)")

	flags.BoolVar(&options.noFalsePositive, "nfp", false, "Do not show false positives")
	flags.BoolVar(&options.noFalsePositive, "no-false-positives", false, "Do not show false positives")
	return flags
}

func parseOptions(args []string) (cliOptions, error) {
	var options cliOptions
	flags := configureFlags(&options, io.Discard)
	if err := flags.Parse(args); err != nil {
		return options, err
	}
	if len(flags.Args()) != 0 {
		return options, fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}

	// which source flags were given, whatever their values
	given := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if (given["u"] || given["username"]) == (given["f"] || given["file"]) {
		return options, errors.New("exactly one of -u/--username or -f/--file is required")
	}

	options.username = strings.TrimSpace(options.username)
	if options.username == "" && options.filePath == "" {
		return options, errors.New("the username or file must not be blank")
	}
	if options.jobs <= 0 {
		return options, errors.New("-j/--jobs must be positive")
	}
	if options.timeout < 0 {
		return options, errors.New("-t/--timeout must not be negative")
	}
	return options, nil
}

func printUsage(w io.Writer) {
	flags := configureFlags(new(cliOptions), w)
	fmt.Fprintln(w, "Usage: gosearch (-u <username> | -f <file>) [options]")
	flags.PrintDefaults()
}

func loadTargets(path string) ([]string, error) {
	input, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open username file %q: %w", path, err)
	}
	defer input.Close()

	scanner := bufio.NewScanner(input)
	targets := make([]string, 0)
	seen := make(map[string]struct{})
	for scanner.Scan() {
		target := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if target == "" || strings.HasPrefix(target, "#") {
			continue
		}
		if _, duplicate := seen[target]; duplicate {
			continue
		}
		seen[target] = struct{}{}
		targets = append(targets, target)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan username file %q: %w", path, err)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("username file %q contains no usernames", path)
	}
	return targets, nil
}

func main() {
	options, err := parseOptions(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(os.Stdout)
			return
		}
		fmt.Fprintf(os.Stderr, "error: %v\nFor help: gosearch -h\n", err)
		os.Exit(1)
	}

	targets := []string{options.username}
	if options.filePath != "" {
		targets, err = loadTargets(options.filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	}

	fileWriter := file.NewFileWriter(options.outputPath)
	if err := fileWriter.CheckWritable(); err != nil {
		fmt.Fprintf(os.Stderr, "error: can't save results to %q: %v\n", options.outputPath, err)
		os.Exit(1)
	}

	screen.Clear()
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "warning: could not load .env: %v\n", err)
	}

	fmt.Print(config.ASCII)
	fmt.Println(config.VERSION)
	fmt.Println(config.SEPERATOR)
	sites, err := search.LoadSites(context.Background(), os.Stdout, builtInSites)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	hashCracker := weakpass.NewHashCracker()
	leakcheckAPIKey := os.Getenv("LEAKCHECK_API_KEY")
	darkEyeHIBRAPIKey := os.Getenv("DARKEYE_HIBR_API_KEY")
	darkEyeBreachHouseAPIKey := os.Getenv("DARKEYE_BREACHHOUSE_API_KEY")
	newModules := []func(io.Writer) modules.Module{
		func(w io.Writer) modules.Module { return gravatar.NewGravatarClient(w, fileWriter) },
		func(w io.Writer) modules.Module { return hudsonrock.NewHudsonRockClient(w, fileWriter) },
		func(w io.Writer) modules.Module { return vantaprism.NewVantaPrismClient(w, fileWriter) },
		func(w io.Writer) modules.Module { return keybase.NewKeyBaseClient(w, fileWriter) },
		func(w io.Writer) modules.Module { return proxynova.NewProxyNovaClient(w, fileWriter) },
		func(w io.Writer) modules.Module { return github.NewGitHubClient(w, fileWriter) },
		func(w io.Writer) modules.Module {
			return breachdirectory.NewBreachDirectoryClient(w, fileWriter, hashCracker, options.breachDirectoryAPIKey)
		},
		func(w io.Writer) modules.Module {
			return leakcheck.NewLeakcheckClient(w, fileWriter, hashCracker, leakcheckAPIKey)
		},
		func(w io.Writer) modules.Module {
			return darkeye.NewDarkEyeClient(w, fileWriter, darkEyeHIBRAPIKey, darkEyeBreachHouseAPIKey)
		},
		func(w io.Writer) modules.Module {
			return search.NewSearchClient(w, fileWriter, sites, options.noFalsePositive)
		},
	}

	startAt := time.Now()
	scan := func(ctx context.Context, target string, out io.Writer) moduleSummary {
		fmt.Fprintln(out, config.SEPERATOR)
		fmt.Fprintf(out, ":: %-38s: %s\n", "Query ", target)
		if options.noFalsePositive {
			fmt.Fprintf(out, ":: %-38s: %v\n", "No False Positives", options.noFalsePositive)
		}

		summary := runModules(ctx, out, target, newModules)
		fmt.Fprintln(out, config.SEPERATOR)
		fmt.Fprintln(out, ":: RESULTS ::")
		fmt.Fprintln(out, config.SEPERATOR)
		for _, result := range summary.results {
			fmt.Fprintf(out, ":: %-38s: %s\n", result.Module, result.Summary)
		}
		fmt.Fprintln(out, config.SEPERATOR)
		return summary
	}

	// the first Ctrl-C ends the scans, which save what they have; stop then
	// restores the default handling, so a second one quits at once
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	context.AfterFunc(ctx, stop)

	outcomes := runScans(ctx, os.Stdout, targets, options.jobs, options.timeout, scan)
	allCompleted := writeScanSummary(os.Stdout, outcomes)
	fmt.Println(config.SEPERATOR)
	fmt.Printf(":: %-38s: %s\n", "Output directory", options.outputPath)
	fmt.Printf(":: %-38s: %s\n", "Completed in", time.Since(startAt).Round(time.Millisecond))
	fmt.Println(config.SEPERATOR)

	if !allCompleted {
		os.Exit(1)
	}
}
