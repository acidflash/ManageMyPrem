// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package enrollapi

import (
	"fmt"
	"testing"
)

// The per-address rate limit holds at most maxTrackedIPs addresses, keeps the limited ones, and limits one address.
func TestRateLimitBounded(t *testing.T) {
	s := &Server{RatePerMin: 2}
	s.allow("192.0.2.9")
	s.allow("192.0.2.9")
	for i := range 3 * maxTrackedIPs {
		s.allow(fmt.Sprintf("2001:db8::%x", i))
	}
	if n := len(s.hits); n > maxTrackedIPs {
		t.Fatalf("%d addresses tracked", n)
	}
	// A full table doesn't reset the limit of an address already at it.
	if s.allow("192.0.2.9") {
		t.Fatal("a full table reset an address's limit")
	}
	s2 := &Server{RatePerMin: 2}
	if !s2.allow("192.0.2.1") || !s2.allow("192.0.2.1") || s2.allow("192.0.2.1") {
		t.Fatal("the limit of one address")
	}
}
