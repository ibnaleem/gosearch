package sanitize

import (
	"strconv"
	"strings"
	"unicode"
)

// EscapeControl writes control characters in s as visible Go escapes such as
// \x1b, so text from a third-party API can't send escape sequences to the
// terminal and no character is silently lost. Tabs and line breaks (\n and
// \r\n) are kept.
func EscapeControl(s string) string {
	var escaped strings.Builder
	for i, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\t' && !strings.HasPrefix(s[i:], "\r\n") {
			escaped.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
			continue
		}
		escaped.WriteRune(r)
	}
	return escaped.String()
}
