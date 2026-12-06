// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package enroll

import (
	"fmt"
	"testing"
)

// T28: the per-address failure counts stay bounded however many addresses fail; addresses at the alert threshold
// are kept when room is made.
func TestFailureCountsBounded(t *testing.T) {
	s := &Service{}
	for range IPFailureAlert {
		s.countFailure("192.0.2.1")
	}
	for i := range 3 * maxTrackedIPs {
		s.countFailure(fmt.Sprintf("2001:db8::%x", i))
	}
	if n := len(s.failures); n > maxTrackedIPs {
		t.Fatalf("%d addresses tracked", n)
	}
	if n := s.countFailure("192.0.2.1"); n != IPFailureAlert+1 {
		t.Fatalf("the address over the threshold was forgotten: %d", n)
	}
}
