package file

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ibnaleem/gosearch/internal/sanitize"
)

// path separators plus characters Windows rejects in file names
var fileNameReplacer = strings.NewReplacer(
	"/", "_", "\\", "_", ":", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_",
)

const maxUsernameFilenameBytes = 100

type FileWriter struct {
	outputPath string
	createdAt  time.Time

	mu      sync.Mutex
	created map[string]os.FileInfo
	owners  map[string]string // lowercased file name -> username
}

func NewFileWriter(path string) *FileWriter {
	return &FileWriter{
		outputPath: path,
		createdAt:  time.Now(),
		created:    make(map[string]os.FileInfo),
		owners:     make(map[string]string),
	}
}

// CheckWritable creates the output directory and a temporary file in it, so a
// run that can't save anything fails before it scans.
func (fw *FileWriter) CheckWritable() error {
	if err := os.MkdirAll(fw.outputPath, 0700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	file, err := os.CreateTemp(fw.outputPath, ".gosearch-*")
	if err != nil {
		return fmt.Errorf("create test file: %w", err)
	}

	if err := errors.Join(file.Close(), os.Remove(file.Name())); err != nil {
		return fmt.Errorf("remove test file: %w", err)
	}

	return nil
}

func (fw *FileWriter) Write(username, content string) error {
	if strings.TrimSpace(username) == "" {
		return fmt.Errorf("username cannot be empty")
	}

	fw.mu.Lock()
	defer fw.mu.Unlock()

	if err := os.MkdirAll(fw.outputPath, 0700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	// a username like "../x" must not escape the output directory
	fileName := fmt.Sprintf("%s_%s.txt", fw.fileName(username), fw.createdAt.Format("2006-01-02_15-04-05"))
	filePath := filepath.Join(fw.outputPath, fileName)

	file, err := fw.open(filePath)
	if err != nil {
		return err
	}
	defer file.Close()

	if _, err := file.WriteString(sanitize.EscapeControl(content)); err != nil {
		return fmt.Errorf("write output file: %w", err)
	}

	return nil
}

// fileName gives each username its own file name for this run. Usernames that
// sanitize to the same name, or differ only in case (one file on
// case-insensitive filesystems), get a numeric suffix in first-come order.
func (fw *FileWriter) fileName(username string) string {
	base := safeUsername(username)
	name := base
	for n := 2; ; n++ {
		owner, used := fw.owners[strings.ToLower(name)]
		if !used {
			fw.owners[strings.ToLower(name)] = username
			return name
		}
		if owner == username {
			return name
		}
		suffix := fmt.Sprintf("_%d", n)
		name = truncate(base, maxUsernameFilenameBytes-len(suffix)) + suffix
	}
}

func safeUsername(username string) string {
	return truncate(fileNameReplacer.Replace(username), maxUsernameFilenameBytes)
}

// truncate cuts s to at most n bytes without splitting a UTF-8 rune
func truncate(s string, n int) string {
	for len(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// open creates the file exclusively on first use, so a pre-planted file or
// symlink is refused, and later reopens it only if it is still that same file.
func (fw *FileWriter) open(filePath string) (*os.File, error) {
	want, known := fw.created[filePath]

	flags := os.O_WRONLY | os.O_APPEND
	if !known {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}

	file, err := os.OpenFile(filePath, flags, 0600)
	if err != nil {
		return nil, fmt.Errorf("open output file: %w", err)
	}

	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("stat output file: %w", err)
	}

	if !known {
		fw.created[filePath] = info
		return file, nil
	}

	if !os.SameFile(want, info) {
		file.Close()
		return nil, fmt.Errorf("output file %s was replaced", filePath)
	}

	return file, nil
}
