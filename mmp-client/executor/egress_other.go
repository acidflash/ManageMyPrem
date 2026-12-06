// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !linux

package executor

// PushEgressRules: there is no mmp-egress outside Linux (the Windows agent downloads artifacts itself, 4.4).
func (x *Executor) PushEgressRules(string) error { return nil }

func (x *Executor) pushEgressLocked(string) error { return nil }
