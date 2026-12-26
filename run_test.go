package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ibnaleem/gosearch/internal/modules"
)

type fakeModule struct {
	out   io.Writer
	name  string
	delay time.Duration
	err   error
	panic any
	block bool
}

func (f fakeModule) Name() string { return f.name }

func (f fakeModule) Search(ctx context.Context, query string) (*modules.Result, error) {
	fmt.Fprintf(f.out, "<%s>", f.name)
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	time.Sleep(f.delay)

	if f.panic != nil {
		panic(f.panic)
	}

	if f.err != nil {
		return nil, f.err
	}

	return &modules.Result{Module: f.name, Summary: "ok"}, nil
}

func fake(name string, delay time.Duration, err error) func(io.Writer) modules.Module {
	return func(out io.Writer) modules.Module {
		return fakeModule{out: out, name: name, delay: delay, err: err}
	}
}

func panicking(name string, value any) func(io.Writer) modules.Module {
	return func(out io.Writer) modules.Module {
		return fakeModule{out: out, name: name, panic: value}
	}
}

func TestRunModulesRunsConcurrentlyAndKeepsOrder(t *testing.T) {
	var out bytes.Buffer
	start := time.Now()
	summary := runModules(context.Background(), &out, "john", []func(io.Writer) modules.Module{
		fake("slow", 400*time.Millisecond, nil),
		fake("broken", 300*time.Millisecond, errors.New("boom")),
		fake("fast", 200*time.Millisecond, nil),
	})
	elapsed := time.Since(start)

	if elapsed > 700*time.Millisecond {
		t.Fatalf("took %v; modules must run at the same time, not one after another", elapsed)
	}
	if len(summary.results) != 2 || summary.results[0].Module != "slow" || summary.results[1].Module != "fast" {
		t.Fatalf("results = %+v, want slow then fast", summary.results)
	}
	if summary.successes != 2 {
		t.Fatalf("successes = %d, want 2", summary.successes)
	}

	got := out.String()
	slow, broken, boom, fast := strings.Index(got, "<slow>"), strings.Index(got, "<broken>"), strings.Index(got, "boom"), strings.Index(got, "<fast>")
	if slow < 0 || broken < slow || boom < broken || fast < boom {
		t.Fatalf("output %q is not in module order", got)
	}
}

func TestRunModulesDoesNotCountSkippedModules(t *testing.T) {
	var out bytes.Buffer
	summary := runModules(context.Background(), &out, "john", []func(io.Writer) modules.Module{
		fake("skipped", 0, modules.ErrSkipped),
		fake("broken", 0, errors.New("boom")),
	})

	if summary.successes != 0 {
		t.Fatalf("successes = %d, want 0: a skipped module did not search", summary.successes)
	}
	if strings.Contains(out.String(), "[x] "+modules.ErrSkipped.Error()) {
		t.Fatalf("output %q reports a skip as an error", out.String())
	}
}

func TestRunModulesRecoversModulePanics(t *testing.T) {
	var out bytes.Buffer
	summary := runModules(context.Background(), &out, "john", []func(io.Writer) modules.Module{
		panicking("broken", "boom"),
		fake("healthy", 0, nil),
	})

	if len(summary.results) != 1 || summary.results[0].Module != "healthy" {
		t.Fatalf("results = %+v, want only healthy", summary.results)
	}
	if !strings.Contains(out.String(), "broken(Search): panic: boom") {
		t.Fatalf("output %q does not report the panic", out.String())
	}
}

func blocking(name string) func(io.Writer) modules.Module {
	return func(out io.Writer) modules.Module {
		return fakeModule{out: out, name: name, block: true}
	}
}

func TestRunModulesStopsAtDeadlineAndKeepsFinishedResults(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	var out bytes.Buffer
	start := time.Now()
	summary := runModules(ctx, &out, "john", []func(io.Writer) modules.Module{
		blocking("slow"),
		fake("fast", 0, nil),
	})
	elapsed := time.Since(start)

	if elapsed > time.Second {
		t.Fatalf("took %v; the slow module must stop at the deadline", elapsed)
	}
	if len(summary.results) != 1 || summary.results[0].Module != "fast" {
		t.Fatalf("results = %+v, want only fast", summary.results)
	}
	if !strings.Contains(out.String(), "[x] context deadline exceeded") {
		t.Fatalf("output %q does not report the deadline", out.String())
	}
}

func TestParseOptionsSourceJobsAndValidation(t *testing.T) {
	valid := []struct {
		name string
		args []string
		want cliOptions
	}{
		{name: "short username and default jobs", args: []string{"-u", "  alice  "}, want: cliOptions{username: "alice", jobs: 1, outputPath: "."}},
		{name: "long username alias", args: []string{"--username", "bob", "--jobs", "4"}, want: cliOptions{username: "bob", jobs: 4, outputPath: "."}},
		{name: "long file and jobs", args: []string{"--file", "users.txt", "--jobs", "3"}, want: cliOptions{filePath: "users.txt", jobs: 3, outputPath: "."}},
		{name: "short file and jobs", args: []string{"-f", "users.txt", "-j", "2"}, want: cliOptions{filePath: "users.txt", jobs: 2, outputPath: "."}},
	}
	for _, test := range valid {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseOptions(test.args)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("options = %+v, want %+v", got, test.want)
			}
		})
	}

	invalid := []struct {
		name string
		args []string
	}{
		{name: "no source", args: nil},
		{name: "both sources", args: []string{"-u", "alice", "-f", "users.txt"}},
		{name: "blank username", args: []string{"-u", "   "}},
		{name: "blank username with file", args: []string{"-u", "   ", "-f", "users.txt"}},
		{name: "empty username with file", args: []string{"-u", "", "-f", "users.txt"}},
		{name: "username with empty file", args: []string{"-u", "alice", "--file", ""}},
		{name: "empty file", args: []string{"-f", ""}},
		{name: "zero jobs", args: []string{"-u", "alice", "-j", "0"}},
		{name: "negative jobs", args: []string{"-u", "alice", "--jobs", "-2"}},
		{name: "negative timeout", args: []string{"-u", "alice", "-t", "-1s"}},
		{name: "positional argument", args: []string{"-u", "alice", "stray"}},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseOptions(test.args); err == nil {
				t.Fatal("parseOptions succeeded; want validation error")
			}
		})
	}
}

func TestLoadTargetsTrimsIgnoresAndDeduplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.txt")
	content := "\uFEFF Alice \r\n\r\n  # ignored\r\nbob\r\n Alice \r\n# comment\r\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	got, err := loadTargets(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Alice", "bob"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("targets = %q, want %q", got, want)
	}
}

func TestLoadTargetsRejectsEmptyAndReadOrScanErrors(t *testing.T) {
	dir := t.TempDir()
	emptyPath := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(emptyPath, []byte("\uFEFF \r\n# comment\r\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	longPath := filepath.Join(dir, "long.txt")
	if err := os.WriteFile(longPath, []byte(strings.Repeat("x", 70*1024)), 0600); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{emptyPath, filepath.Join(dir, "missing.txt"), longPath} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if _, err := loadTargets(path); err == nil {
				t.Fatalf("loadTargets(%q) succeeded; want error", path)
			}
		})
	}
}

func TestRunScansBoundsWorkersAndKeepsOutputTogether(t *testing.T) {
	usernames := []string{"alice", "bob", "carol", "dave", "eve"}
	const jobs = 2
	var active, maxActive int32
	entered := make(chan struct{}, len(usernames))
	release := make(chan struct{})
	done := make(chan []scanOutcome, 1)
	var out bytes.Buffer
	go func() {
		done <- runScans(context.Background(), &out, usernames, jobs, 0, func(_ context.Context, username string, output io.Writer) moduleSummary {
			current := atomic.AddInt32(&active, 1)
			for {
				previous := atomic.LoadInt32(&maxActive)
				if current <= previous || atomic.CompareAndSwapInt32(&maxActive, previous, current) {
					break
				}
			}
			entered <- struct{}{}
			<-release
			fmt.Fprintf(output, "[%s:start][%s:end]", username, username)
			atomic.AddInt32(&active, -1)
			return moduleSummary{successes: 1}
		})
	}()

	for range jobs {
		select {
		case <-entered:
		case <-time.After(time.Second):
			close(release)
			t.Fatal("worker pool did not start the configured number of scans")
		}
	}
	moreStarted := false
	select {
	case <-entered:
		moreStarted = true
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	outcomes := <-done
	if moreStarted {
		t.Error("more scans started than the jobs limit")
	}
	if got := atomic.LoadInt32(&maxActive); got != jobs {
		t.Errorf("max concurrent scans = %d, want %d", got, jobs)
	}
	if len(outcomes) != len(usernames) {
		t.Fatalf("outcomes = %d, want %d", len(outcomes), len(usernames))
	}
	for i, username := range usernames {
		if outcomes[i].username != username || outcomes[i].status != scanStatusCompleted {
			t.Errorf("outcome[%d] = %+v, want completed %q", i, outcomes[i], username)
		}
		block := fmt.Sprintf("[%s:start][%s:end]", username, username)
		if !strings.Contains(out.String(), block) {
			t.Errorf("output %q does not keep %q together", out.String(), block)
		}
	}
}

func TestRunScansClassifiesPartialFailuresAndPanics(t *testing.T) {
	outcomes := runScans(context.Background(), io.Discard, []string{"partial", "failed", "panic", "healthy"}, 1, 0, func(_ context.Context, username string, _ io.Writer) moduleSummary {
		switch username {
		case "partial":
			return moduleSummary{successes: 1, results: []modules.Result{{Module: "ok"}}}
		case "failed":
			return moduleSummary{}
		case "healthy":
			return moduleSummary{successes: 1}
		default:
			panic("scan boom")
		}
	})

	want := []scanStatus{scanStatusCompleted, scanStatusFailed, scanStatusFailed, scanStatusCompleted}
	for i, status := range want {
		if outcomes[i].status != status {
			t.Errorf("outcome[%d] status = %v, want %v", i, outcomes[i].status, status)
		}
	}
}

func TestRunScansAppliesTimeoutPerUsernameAndContinues(t *testing.T) {
	outcomes := runScans(context.Background(), io.Discard, []string{"slow", "healthy"}, 1, 20*time.Millisecond, func(ctx context.Context, username string, _ io.Writer) moduleSummary {
		if username == "slow" {
			<-ctx.Done()
			return moduleSummary{}
		}
		if err := ctx.Err(); err != nil {
			return moduleSummary{}
		}
		return moduleSummary{successes: 1}
	})

	if outcomes[0].status != scanStatusTimedOut {
		t.Errorf("slow status = %v, want timed-out", outcomes[0].status)
	}
	if outcomes[1].status != scanStatusCompleted {
		t.Errorf("healthy status = %v, want completed", outcomes[1].status)
	}
}

func TestRunScansStopsStartingScansWhenInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var scanned []string
	outcomes := runScans(ctx, io.Discard, []string{"done", "running", "waiting"}, 1, time.Minute, func(ctx context.Context, username string, _ io.Writer) moduleSummary {
		scanned = append(scanned, username)
		if username == "running" {
			cancel()
			<-ctx.Done()
		}
		return moduleSummary{successes: 1}
	})

	if len(scanned) != 2 {
		t.Errorf("scanned = %v, want no scan started after the interrupt", scanned)
	}
	for i, want := range []scanStatus{scanStatusCompleted, scanStatusInterrupted, scanStatusInterrupted} {
		if outcomes[i].status != want {
			t.Errorf("%s status = %v, want %v", outcomes[i].username, outcomes[i].status, want)
		}
	}

	var out bytes.Buffer
	if writeScanSummary(&out, outcomes) || !strings.Contains(out.String(), "interrupted: 2") {
		t.Errorf("summary = %q, want 2 interrupted scans reported as not completed", out.String())
	}
}

func TestWriteScanSummaryCountsStatuses(t *testing.T) {
	var out bytes.Buffer
	if writeScanSummary(io.Discard, []scanOutcome{{status: scanStatusCompleted}}) != true {
		t.Error("all scans completed, want true")
	}
	if writeScanSummary(&out, []scanOutcome{
		{status: scanStatusCompleted},
		{status: scanStatusCompleted},
		{status: scanStatusFailed},
		{status: scanStatusTimedOut},
	}) {
		t.Error("some scans failed, want false")
	}
	got := out.String()
	for _, want := range []string{"completed: 2", "failed: 1", "timed-out: 1"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary %q lacks %q", got, want)
		}
	}
}

func TestRunScansStreamsOutputWhenScanningOneAtATime(t *testing.T) {
	var out syncBuffer
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		runScans(context.Background(), &out, []string{"alice"}, 4, 0, func(_ context.Context, _ string, w io.Writer) moduleSummary {
			fmt.Fprint(w, "progress")
			<-release
			return moduleSummary{successes: 1}
		})
	}()

	deadline := time.After(time.Second)
	for {
		out.mu.Lock()
		streamed := strings.Contains(out.buf.String(), "progress")
		out.mu.Unlock()
		if streamed {
			break
		}
		select {
		case <-deadline:
			close(release)
			t.Fatal("output was held back until the scan finished")
		case <-time.After(5 * time.Millisecond):
		}
	}
	close(release)
	<-done
}
