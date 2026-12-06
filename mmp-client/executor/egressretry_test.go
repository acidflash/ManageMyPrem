// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

package executor

import (
	"path/filepath"
	"testing"
	"time"
)

// A failed egress rules push is retried (one retry loop at a time, a bounded number of times).
func TestEgressPushRetried(t *testing.T) {
	r := newRig(t)
	every, max := egressRetryEvery, egressRetryMax
	egressRetryEvery, egressRetryMax = 20*time.Millisecond, 10
	defer func() { egressRetryEvery, egressRetryMax = every, max }()
	r.x.EgressControl = filepath.Join(t.TempDir(), "missing.sock")
	r.x.pushEgress()
	r.x.pushEgress()
	if !r.x.egressRetry.Load() {
		t.Fatal("no retry pending after a failed push")
	}
	time.Sleep(100 * time.Millisecond)
	if !r.x.egressRetry.Load() {
		t.Fatal("the retry stopped while mmp-egress is still unreachable")
	}
	time.Sleep(500 * time.Millisecond)
	if r.x.egressRetry.Load() {
		t.Fatal("the retries didn't end")
	}
}
