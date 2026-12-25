package sanitize

import (
	"strings"
	"unicode"
)

// StripControl removes control characters from s, so text from a third-party
// API can't send escape sequences to the terminal. Newlines and tabs are kept.
func StripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, s)
}
