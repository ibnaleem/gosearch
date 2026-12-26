package modules

import (
	"strings"
	"testing"

	"github.com/ibnaleem/gosearch/internal/theme"
)

func TestSayWritesTheSameLineToBoth(t *testing.T) {
	var out, saved strings.Builder
	Say(&out, &saved, "%-5s : %s", "Name", "100%")

	const line = "Name  : 100%"
	if want := theme.Green(line).String() + "\n"; out.String() != want {
		t.Errorf("terminal = %q, want %q", out.String(), want)
	}
	if want := line + "\n"; saved.String() != want {
		t.Errorf("saved = %q, want %q", saved.String(), want)
	}
}
