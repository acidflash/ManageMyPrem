// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

import (
	"fmt"
	"sort"

	"mmp/common/canon"
	"mmp/common/refusal"
)

// Envelope types (Common 4.3) and their payload schemas (5.1–5.13).
var types = map[string]checker{
	"POLICY": policy, "BASELINE": baseline, "DEVICE_RECORD": deviceRecord, "TASK": task, "CONFIG_ITEM": configItem,
	"CATALOG": catalog, "REVOCATION": revocation, "JOB": job, "APPROVAL": approval, "STANDING_APPROVAL": standingApproval,
	"SETTINGS": settings, "CANCEL": cancel, "RESULT": result, "INVENTORY": inventory, "LOGBATCH": logbatch,
	"STATUS": status, "HEALTH": health, "ENROLL_PROOF": enrollProof,
}

// Built-in actions whose RESULT.structured has a schema in Common 5.14 (wua.scan and wua.install typed from the
// Windows Update PoC, change list v2.26 N113 onwards).
var structured = map[string]checker{
	"health.collect": healthSample(), "service.status": serviceStatus, "system.reboot": systemReboot,
	"winget.upgrade": wingetUpgrade, "wua.scan": wuaScan, "wua.install": wuaInstall,
	"pkg.list_updates": pkgListUpdates, "pkg.upgrade": pkgUpgrade, // slice 9b (N268)
}

// Types lists the envelope types with a payload schema.
func Types() []string { return keys(types) }

// StructuredActions lists the built-in actions whose structured result has a schema.
func StructuredActions() []string { return keys(structured) }

func keys(mp map[string]checker) []string {
	out := make([]string, 0, len(mp))
	for k := range mp {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Validate checks a payload's bytes against the schema of typ. Bytes that don't parse strictly are E_NONCANONICAL
// (L1; this function doesn't require canonical form, envelope.Opened.Decode does); a schema failure is E_SCHEMA
// with the JSON pointer of the first failing member; an unknown type is E_ENVELOPE.
func Validate(typ string, payload []byte) (refusal.Code, string, error) {
	v, err := canon.Parse(payload)
	if err != nil {
		return refusal.NonCanonical, "", err
	}
	code, path := ValidateValue(typ, v)
	if code != refusal.OK {
		return code, path, fmt.Errorf("schema: %s payload refused at %q", typ, path)
	}
	return refusal.OK, "", nil
}

// ValidateValue is Validate for an already parsed payload (canon.Parse output).
func ValidateValue(typ string, v canon.Value) (refusal.Code, string) {
	c, ok := types[typ]
	if !ok {
		return refusal.Envelope, ""
	}
	return run(c, v)
}

// Structured checks RESULT.structured of a built-in action (Common 5.14). Actions without a schema here pass.
func Structured(action string, v canon.Value) (refusal.Code, string) {
	c, ok := structured[action]
	if !ok {
		return refusal.OK, ""
	}
	return run(c, v)
}

func run(c checker, v canon.Value) (refusal.Code, string) {
	if bad, ok := c.check(v, ""); !ok {
		return refusal.Schema, bad
	}
	return refusal.OK, ""
}

func parse(b []byte) (canon.Value, error) { return canon.Parse(b) }
