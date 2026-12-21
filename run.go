package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/ibnaleem/gosearch/internal/config"
	"github.com/ibnaleem/gosearch/internal/modules"
	"github.com/ibnaleem/gosearch/internal/theme"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

type moduleRun struct {
	out    syncBuffer
	done   chan struct{}
	result *modules.Result
	err    error
}

type moduleSummary struct {
	results   []modules.Result
	successes int
	failures  int
}

type scanStatus uint8

const (
	scanStatusUnknown scanStatus = iota
	scanStatusCompleted
	scanStatusFailed
	scanStatusTimedOut
)

func (s scanStatus) String() string {
	switch s {
	case scanStatusCompleted:
		return "completed"
	case scanStatusFailed:
		return "failed"
	case scanStatusTimedOut:
		return "timed-out"
	default:
		return "unknown"
	}
}

type scanOutcome struct {
	index          int
	username       string
	status         scanStatus
	results        []modules.Result
	moduleFailures int
	output         []byte
	err            error
}

type scanFunc func(context.Context, string, io.Writer) moduleSummary

func runModules(ctx context.Context, w io.Writer, query string, newModules []func(io.Writer) modules.Module) moduleSummary {
	runs := make([]*moduleRun, len(newModules))
	for i, newModule := range newModules {
		run := &moduleRun{done: make(chan struct{})}
		runs[i] = run
		go func() {
			defer close(run.done)
			name := "module"
			defer func() {
				if recovered := recover(); recovered != nil {
					run.err = fmt.Errorf("%s(Search): panic: %v", name, recovered)
				}
			}()
			module := newModule(&run.out)
			name = module.Name()
			run.result, run.err = module.Search(ctx, query)
		}()
	}

	var summary moduleSummary
	for _, run := range runs {
		<-run.done
		fmt.Fprintln(w, config.SEPERATOR)
		_, _ = w.Write(run.out.buf.Bytes())

		if run.err != nil {
			summary.failures++
			theme.Redf("[x] %v", run.err).Fprintln(w)
			continue
		}

		summary.successes++
		if run.result != nil {
			summary.results = append(summary.results, *run.result)
		}
	}

	return summary
}

func runScans(ctx context.Context, w io.Writer, usernames []string, jobs int, timeout time.Duration, scan scanFunc) []scanOutcome {
	if len(usernames) == 0 {
		return nil
	}
	if jobs < 1 {
		jobs = 1
	}
	if jobs > len(usernames) {
		jobs = len(usernames)
	}

	type scanJob struct {
		index    int
		username string
	}
	jobsCh := make(chan scanJob)
	outcomesCh := make(chan scanOutcome, jobs)

	var workers sync.WaitGroup
	workers.Add(jobs)
	for range jobs {
		go func() {
			defer workers.Done()
			for job := range jobsCh {
				outcomesCh <- runScan(ctx, job.index, job.username, timeout, scan)
			}
		}()
	}

	go func() {
		for index, username := range usernames {
			jobsCh <- scanJob{index: index, username: username}
		}
		close(jobsCh)
		workers.Wait()
		close(outcomesCh)
	}()

	outcomes := make([]scanOutcome, len(usernames))
	for outcome := range outcomesCh {
		if len(outcome.output) > 0 {
			_, _ = w.Write(outcome.output)
		}
		outcome.output = nil
		outcomes[outcome.index] = outcome
		fmt.Fprintf(w, ":: Scan %-38s: %s\n", outcome.username, outcome.status)
		if outcome.err != nil {
			fmt.Fprintf(w, "[x] %v\n", outcome.err)
		}
	}

	return outcomes
}

func runScan(ctx context.Context, index int, username string, timeout time.Duration, scan scanFunc) (outcome scanOutcome) {
	outcome.index = index
	outcome.username = username

	var scanCtx context.Context
	var cancel context.CancelFunc
	if timeout > 0 {
		scanCtx, cancel = context.WithTimeout(ctx, timeout)
	} else {
		scanCtx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	var output bytes.Buffer
	var summary moduleSummary
	var panicErr error
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				panicErr = fmt.Errorf("scan panicked: %v", recovered)
			}
		}()
		summary = scan(scanCtx, username, &output)
	}()

	outcome.results = summary.results
	outcome.moduleFailures = summary.failures
	outcome.output = output.Bytes()
	switch {
	case scanCtx.Err() == context.DeadlineExceeded:
		outcome.status = scanStatusTimedOut
		outcome.err = context.DeadlineExceeded
	case panicErr != nil:
		outcome.status = scanStatusFailed
		outcome.err = panicErr
	case summary.successes == 0:
		outcome.status = scanStatusFailed
	default:
		outcome.status = scanStatusCompleted
	}

	return outcome
}

func writeScanSummary(w io.Writer, outcomes []scanOutcome) {
	var completed, failed, timedOut int
	for _, outcome := range outcomes {
		switch outcome.status {
		case scanStatusCompleted:
			completed++
		case scanStatusFailed:
			failed++
		case scanStatusTimedOut:
			timedOut++
		}
	}
	fmt.Fprintf(w, ":: Scan Summary :: completed: %d, failed: %d, timed-out: %d\n", completed, failed, timedOut)
}
