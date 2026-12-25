package sanitize

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// EscapeControl writes control characters and invalid UTF-8 bytes in s as
// visible Go escapes such as \x1b, so text from a third-party API can't send
// escape sequences to the terminal and nothing is silently lost. Tabs and line
// breaks (\n and \r\n) are kept.
func EscapeControl(s string) string {
	var escaped strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		invalid := r == utf8.RuneError && size == 1
		control := unicode.IsControl(r) && r != '\n' && r != '\t' && !strings.HasPrefix(s, "\r\n")
		if invalid || control {
			escaped.WriteString(strings.Trim(strconv.Quote(s[:size]), `"`))
		} else {
			escaped.WriteString(s[:size])
		}
		s = s[size:]
	}
	return escaped.String()
}
