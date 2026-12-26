package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/ibnaleem/gosearch/internal/config"
	"github.com/ibnaleem/gosearch/internal/modules"
	"github.com/ibnaleem/gosearch/internal/theme"
)

// syncBuffer collects one module's output; modules like Search print from
// several goroutines at once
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
}

type scanStatus string

const (
	scanStatusCompleted   scanStatus = "completed"
	scanStatusFailed      scanStatus = "failed"
	scanStatusTimedOut    scanStatus = "timed-out"
	scanStatusInterrupted scanStatus = "interrupted"
)

type scanOutcome struct {
	username string
	status   scanStatus
	err      error
}

type scanFunc func(context.Context, string, io.Writer) moduleSummary

// runModules searches query with every module at once, then prints each
// module's output under its own separator in the order given, as soon as it
// and every module before it have finished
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

		if errors.Is(run.err, modules.ErrSkipped) {
			continue // the module already printed why it skipped
		}
		if run.err != nil {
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

// runScans scans up to jobs usernames at once. With more than one job, each
// scan's output is buffered and printed as one block when it finishes, so
// concurrent scans never interleave; outcomes keep the order of usernames.
// Once ctx is cancelled, usernames that haven't started count as interrupted.
func runScans(ctx context.Context, w io.Writer, usernames []string, jobs int, timeout time.Duration, scan scanFunc) []scanOutcome {
	outcomes := make([]scanOutcome, len(usernames))
	slots := make(chan struct{}, max(min(jobs, len(usernames)), 1))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, username := range usernames {
		slots <- struct{}{}
		if ctx.Err() != nil {
			<-slots
			outcomes[i] = scanOutcome{username: username, status: scanStatusInterrupted, err: ctx.Err()}
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			// one scan at a time can't interleave, so it streams straight to w
			var buffered bytes.Buffer
			out := io.Writer(&buffered)
			if cap(slots) == 1 {
				out = w
			}
			outcome := runScan(ctx, username, timeout, scan, out)

			mu.Lock()
			defer mu.Unlock()
			_, _ = w.Write(buffered.Bytes())
			fmt.Fprintf(w, ":: Scan %-38s: %s\n", username, outcome.status)
			if outcome.err != nil {
				fmt.Fprintf(w, "[x] %v\n", outcome.err)
			}
			outcomes[i] = outcome
		})
	}
	wg.Wait()
	return outcomes
}

// runScan completes when at least one module succeeded, fails when none did
// or the scan panicked, times out when its own deadline expires, and is
// interrupted when ctx is cancelled.
func runScan(ctx context.Context, username string, timeout time.Duration, scan scanFunc, out io.Writer) (outcome scanOutcome) {
	outcome.username = username
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			outcome.status, outcome.err = scanStatusFailed, fmt.Errorf("scan panicked: %v", recovered)
		}
	}()

	summary := scan(ctx, username, out)
	ctxErr := ctx.Err() // read once: the deadline can pass between two checks
	switch {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		outcome.status, outcome.err = scanStatusTimedOut, ctxErr
	case ctxErr != nil:
		outcome.status, outcome.err = scanStatusInterrupted, ctxErr
	case summary.successes == 0:
		outcome.status = scanStatusFailed
	default:
		outcome.status = scanStatusCompleted
	}
	return outcome
}

// writeScanSummary prints how many scans ended in each status and reports
// whether every scan completed
func writeScanSummary(w io.Writer, outcomes []scanOutcome) bool {
	counts := make(map[scanStatus]int)
	for _, outcome := range outcomes {
		counts[outcome.status]++
	}
	fmt.Fprintf(w, ":: Scan Summary :: completed: %d, failed: %d, timed-out: %d",
		counts[scanStatusCompleted], counts[scanStatusFailed], counts[scanStatusTimedOut])
	if interrupted := counts[scanStatusInterrupted]; interrupted > 0 {
		fmt.Fprintf(w, ", interrupted: %d", interrupted)
	}
	fmt.Fprintln(w)
	return counts[scanStatusCompleted] == len(outcomes)
}
