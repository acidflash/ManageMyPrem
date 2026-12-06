// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"encoding/json"

	"mmp/client/egress"
	"mmp/client/executor/store"
	"mmp/common/payload"
)

// PushEgressRules sends the active egress_rules CONFIG_ITEM (at most one, N259) to mmp-egress over its control
// socket (LLD Client 7.2 set_rules), or clears the rules when none is active.
// Reading the rules and sending them is one step under egressMu: pushes from object installs, task registrations
// and the retry loop can't interleave, so the last push sends the rules of the last committed state, and an older
// read (before a REVOCATION) can't overwrite a newer one.
func (x *Executor) PushEgressRules(ctl string) error {
	x.egressMu.Lock()
	defer x.egressMu.Unlock()
	return x.pushEgressLocked(ctl)
}

// pushEgressLocked is PushEgressRules with egressMu held.
func (x *Executor) pushEgressLocked(ctl string) error {
	ds, items, err := store.ActiveConfig(x.Store.DB, "egress_rules")
	if err != nil {
		return err
	}
	r := egress.Rules{}
	if len(items) == 1 {
		var e payload.EgressRules
		if err := json.Unmarshal(items[0].Body, &e); err != nil {
			return err
		}
		r.Body, r.Digest = &e, ds[0]
	}
	return egress.Call(ctl, egress.OpSetRules, r)
}
