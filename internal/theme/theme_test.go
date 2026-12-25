package theme

import (
	"bytes"
	"testing"
)

func TestTextEscapesControlCharactersButKeepsColors(t *testing.T) {
	var out bytes.Buffer
	Greenf("OS\t: %s\r\n", "Windows\x1b[2J\x1b]0;owned\a\r\x7f\u009b\xff é 日本").Fprint(&out)

	want := CurrentTheme.Green + "OS\t: Windows\\x1b[2J\\x1b]0;owned\\a\\r\\x7f\\u009b\\xff é 日本\r\n" + CurrentTheme.Reset
	if out.String() != want {
		t.Errorf("output = %q, want %q", out.String(), want)
	}
}
