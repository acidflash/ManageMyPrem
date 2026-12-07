// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs

import (
	"strings"
	"testing"
)

func TestCleanLabel(t *testing.T) {
	for in, want := range map[string]string{"": "", "  Patch night  ": "Patch night", "Före uppgraderingen – kontroll": "Före uppgraderingen – kontroll",
		strings.Repeat("å", MaxLabel): strings.Repeat("å", MaxLabel)} {
		if got, err := CleanLabel(in); err != nil || got != want {
			t.Errorf("CleanLabel(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{strings.Repeat("x", MaxLabel+1), "two\nlines", "tab\there", "bidi‮override", "zero​width", "nul\x00"} {
		if got, err := CleanLabel(in); err == nil {
			t.Errorf("CleanLabel(%q) = %q, want an error", in, got)
		}
	}
}
