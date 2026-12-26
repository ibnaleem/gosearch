package file

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func TestConcurrentWritesDoNotInterleave(t *testing.T) {
	dir := t.TempDir()
	fw := NewFileWriter(dir)

	const writers = 32
	chunk := func(i int) string {
		return strings.Repeat(string(rune('A'+i%26)), 256*1024) + "\n"
	}

	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			if err := fw.Write("john", chunk(i)); err != nil {
				t.Errorf("Write: %v", err)
			}
		})
	}
	wg.Wait()

	files, _ := filepath.Glob(filepath.Join(dir, "john_*.txt"))
	if len(files) != 1 {
		t.Fatalf("want 1 output file, got %v", files)
	}

	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != writers {
		t.Fatalf("got %d lines, want %d: chunks interleaved", len(lines), writers)
	}
	for i, line := range lines {
		if len(line) != 256*1024 || strings.Trim(line, line[:1]) != "" {
			t.Fatalf("line %d is a mix of chunks", i)
		}
	}
}

func TestWriteCreatesPrivateDirAndFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}

	dir := filepath.Join(t.TempDir(), "results")
	fw := NewFileWriter(dir)
	if err := fw.Write("john", "x"); err != nil {
		t.Fatal(err)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0700 {
		t.Errorf("dir mode = %o, want 700", got)
	}

	files, _ := filepath.Glob(filepath.Join(dir, "john_*.txt"))
	if len(files) != 1 {
		t.Fatalf("want 1 output file, got %v", files)
	}
	fileInfo, err := os.Stat(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := fileInfo.Mode().Perm(); got != 0600 {
		t.Errorf("file mode = %o, want 600", got)
	}
}

func TestWriteRefusesPreplantedSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "target.txt")
	if err := os.WriteFile(target, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}

	fw := NewFileWriter(dir)
	name := "john_" + fw.createdAt.Format("2006-01-02_15-04-05") + ".txt"
	if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	if err := fw.Write("john", "secret"); err == nil {
		t.Error("Write succeeded through a pre-planted symlink")
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Errorf("symlink target modified: %q", got)
	}
}

func TestWriteBoundsLongUsernameFilename(t *testing.T) {
	dir := t.TempDir()
	fw := NewFileWriter(dir)
	// the leading byte puts the 100-byte cut inside a two-byte rune
	username := "a" + strings.Repeat("ü", 200)

	if err := fw.Write(username, "result"); err != nil {
		t.Fatal(err)
	}

	files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("want one output file, got %v", files)
	}

	base := filepath.Base(files[0])
	prefix := strings.TrimSuffix(base, "_"+fw.createdAt.Format("2006-01-02_15-04-05")+".txt")
	if len(prefix) > maxUsernameFilenameBytes {
		t.Fatalf("username portion is %d bytes, want at most %d", len(prefix), maxUsernameFilenameBytes)
	}
	if !utf8.ValidString(prefix) {
		t.Fatalf("username portion %q splits a UTF-8 rune", prefix)
	}
}

func TestDistinctUsernamesGetSeparateFilesAndExactWritesAggregate(t *testing.T) {
	dir := t.TempDir()
	fw := NewFileWriter(dir)
	if err := fw.Write("a/b", "first"); err != nil {
		t.Fatal(err)
	}
	if err := fw.Write("a?b", "second"); err != nil {
		t.Fatal(err)
	}
	if err := fw.Write("a/b", "again"); err != nil {
		t.Fatal(err)
	}
	if err := fw.Write("Alice", "upper"); err != nil {
		t.Fatal(err)
	}
	if err := fw.Write("alice", "lower"); err != nil {
		t.Fatal(err)
	}

	files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 4 {
		t.Fatalf("got %d result files, want 4", len(files))
	}

	contents := make(map[string]string, len(files))
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		contents[string(data)] = filepath.Base(path)
	}
	if _, ok := contents["firstagain"]; !ok {
		t.Errorf("same username writes did not aggregate: %v", contents)
	}
	if _, ok := contents["second"]; !ok {
		t.Errorf("distinct sanitized username did not get its own file: %v", contents)
	}
	if _, ok := contents["upper"]; !ok {
		t.Errorf("uppercase username did not get its own file: %v", contents)
	}
	if _, ok := contents["lower"]; !ok {
		t.Errorf("case-distinct username did not get its own file: %v", contents)
	}
	wantFirstName := "a_b_" + fw.createdAt.Format("2006-01-02_15-04-05") + ".txt"
	if contents["firstagain"] != wantFirstName {
		t.Errorf("first filename = %q, want existing name %q", contents["firstagain"], wantFirstName)
	}
}

func TestCollidingNamesGetStableNumericSuffixes(t *testing.T) {
	fw := NewFileWriter(t.TempDir())
	for _, username := range []string{"a", "A", "a_2", "A"} {
		if err := fw.Write(username, username); err != nil {
			t.Fatal(err)
		}
	}

	stamp := "_" + fw.createdAt.Format("2006-01-02_15-04-05") + ".txt"
	want := map[string]string{"a" + stamp: "a", "A_2" + stamp: "AA", "a_2_2" + stamp: "a_2"}

	// compare the listed names, not paths opened by name: a case-insensitive
	// filesystem would open "a_2" for "A_2" and hide a wrong case
	entries, err := os.ReadDir(fw.outputPath)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string, len(entries))
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(fw.outputPath, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		got[entry.Name()] = string(data)
	}
	if !maps.Equal(got, want) {
		t.Errorf("files = %v, want %v", got, want)
	}
}

func TestSuffixedNamesStayWithinTheUsernameBound(t *testing.T) {
	fw := NewFileWriter(t.TempDir())
	long := strings.Repeat("x", maxUsernameFilenameBytes)
	for _, username := range []string{long + "a", long + "b"} {
		if err := fw.Write(username, username); err != nil {
			t.Fatal(err)
		}
	}

	files, err := filepath.Glob(filepath.Join(fw.outputPath, "*.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("want 2 files, got %v", files)
	}
	stamp := "_" + fw.createdAt.Format("2006-01-02_15-04-05") + ".txt"
	for _, path := range files {
		if prefix := strings.TrimSuffix(filepath.Base(path), stamp); len(prefix) > maxUsernameFilenameBytes {
			t.Errorf("username portion %q is %d bytes, want at most %d", prefix, len(prefix), maxUsernameFilenameBytes)
		}
	}
}

func TestWriteEscapesControlCharacters(t *testing.T) {
	fw := NewFileWriter(t.TempDir())
	if err := fw.Write("alice", "OS\t: Windows\x1b[2J\x1b]0;owned\a\r\x7f\u009b\xff é 日本\r\nnext\n"); err != nil {
		t.Fatal(err)
	}

	files, err := filepath.Glob(filepath.Join(fw.outputPath, "*.txt"))
	if err != nil || len(files) != 1 {
		t.Fatalf("files = %v, err = %v, want one file", files, err)
	}
	got, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if want := "OS\t: Windows\\x1b[2J\\x1b]0;owned\\a\\r\\x7f\\u009b\\xff é 日本\r\nnext\n"; string(got) != want {
		t.Errorf("content = %q, want %q", got, want)
	}
}

func TestCheckWritable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "results")
	if err := NewFileWriter(dir).CheckWritable(); err != nil {
		t.Fatalf("missing directory: err = %v, want it created", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("entries = %v, err = %v, want an empty directory", entries, err)
	}

	notADir := filepath.Join(dir, "file")
	if err := os.WriteFile(notADir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := NewFileWriter(notADir).CheckWritable(); err == nil {
		t.Fatal("output path is a file: err = nil, want an error")
	}
}

func TestCheckWritableRejectsReadOnlyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions don't stop writes here")
	}

	dir := filepath.Join(t.TempDir(), "results")
	if err := os.Mkdir(dir, 0500); err != nil {
		t.Fatal(err)
	}
	if err := NewFileWriter(dir).CheckWritable(); err == nil {
		t.Fatal("read-only directory: err = nil, want an error")
	}
}
