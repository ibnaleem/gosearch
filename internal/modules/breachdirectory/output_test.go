package breachdirectory

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ibnaleem/gosearch/internal/modules"
)

func TestSearchPrintsToGivenWriter(t *testing.T) {
	var out bytes.Buffer
	bdc := NewBreachDirectoryClient(&out, nil, nil, "")

	if _, err := bdc.Search(context.Background(), "john"); !errors.Is(err, modules.ErrSkipped) {
		t.Fatalf("Search err = %v, want ErrSkipped", err)
	}

	if !strings.Contains(out.String(), "Skipping Breach Directory") {
		t.Fatalf("output = %q, want the skip notice", out.String())
	}
}
