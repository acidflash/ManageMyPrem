// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

import "fmt"

// ---- 5.6 CATALOG (the signed header)

var catalog = obj{members: m("generation", req(tPos), "created_at", req(tTime), "active", req(set(tDigest)))}

// ---- 5.7 REVOCATION

var itemRefs = map[string]checker{"task_digest": tDigest, "config_digest": tDigest, "task_id": tTaskID,
	"standing_id": tUUID, "approver_key": tWaKID} // N60

var revItem = obj{members: m(
	"kind", req(enum("task_digest", "task_id", "config_digest", "standing_id", "approver_key")),
	"ref", member{pres: always(required), dyn: func(o map[string]any) checker {
		if k, ok := o["kind"].(string); ok && itemRefs[k] != nil {
			return itemRefs[k]
		}
		return tText
	}},
)}

func isCheckpoint(o map[string]any) bool { return o["checkpoint"] == true }

func ordinary(o map[string]any) bool { return !isCheckpoint(o) }

func whenCheckpoint(r rule) rule {
	return func(o map[string]any, p string) (string, bool) {
		if !isCheckpoint(o) {
			return pass()
		}
		return r(o, p)
	}
}

var revocation = obj{members: m(
	"revocation_seq", req(tPos),
	"items", req(list(revItem)),
	"reason", req(tText),
	"checkpoint", opt(constT{true}), // N61
	"checkpoint_set", only(isCheckpoint, tUUID),
	"part", only(isCheckpoint, tPos),
	"parts", only(isCheckpoint, tPos),
	"checkpoint_base", only(isCheckpoint, tNonNeg),
	"prev_digest", only(ordinary, nullable{tDigest}),
	"head_digest", only(isCheckpoint, tDigest),
	"recovery", onlyOpt(isCheckpoint, constT{true}),
), rules: []rule{
	whenCheckpoint(func(o map[string]any, p string) (string, bool) {
		if num(o, "part") > num(o, "parts") {
			return fail(p + "/part")
		}
		return pass()
	}),
	whenCheckpoint(func(o map[string]any, p string) (string, bool) { // R190: a recovery set is part 1 of 1
		if o["recovery"] == true {
			if num(o, "part") != 1 {
				return fail(p + "/part")
			}
			if num(o, "parts") != 1 {
				return fail(p + "/parts")
			}
		}
		return pass()
	}),
	whenCheckpoint(func(o map[string]any, p string) (string, bool) { // part 1 on 0; part k on part k-1's seq, below its own
		base := num(o, "checkpoint_base")
		if num(o, "part") == 1 && base != 0 || num(o, "part") > 1 && (base < 1 || base >= num(o, "revocation_seq")) {
			return fail(p + "/checkpoint_base")
		}
		return pass()
	}),
	func(o map[string]any, p string) (string, bool) { // R181: prev_digest null exactly at seq 1
		if !isCheckpoint(o) && (o["prev_digest"] == nil) != (num(o, "revocation_seq") == 1) {
			return fail(p + "/prev_digest")
		}
		return pass()
	},
}}

// ---- 5.8 JOB, 5.9 APPROVAL, 5.10 STANDING_APPROVAL, 5.11 SETTINGS, 5.12 CANCEL

// paramValue: string, int, bool or a list of strings (5.4.1); checked against the task's specs later.
type paramValue struct{}

func (paramValue) check(v any, p string) (string, bool) {
	switch x := v.(type) {
	case string, int64, bool:
		return pass()
	case []any:
		for _, e := range x {
			if _, ok := e.(string); !ok {
				return fail(p)
			}
		}
		return pass()
	}
	return fail(p)
}

var job = obj{members: m(
	"job_id", req(tUUID), "device_id", req(tUUID), "task_digest", req(tDigest),
	"params", req(mapT{key: tParam, val: paramValue{}}),
	"issued_at", req(tTime), "not_before", req(tTime), "not_after", req(tTime),
	"policy_version", req(tPos),
	"authorization", req(obj{members: m( // N62
		"mode", req(enum("none", "approval", "standing")),
		"standing_id", only(is("mode", "standing"), tUUID),
		"batch_id", onlyOpt(is("mode", "approval"), tUUID),
	)}),
	"artifact_ref", opt(obj{members: m("package_id", req(tWinget), "version", req(tName), "installer_sha256", req(tHex64))}),
	"after_job", opt(obj{members: m("job_id", req(tUUID), "job_digest", req(tDigest))}), // N232
), rules: []rule{less("not_before", "not_after", false)}} // N63

func jobSubject(o map[string]any) bool {
	_, j := o["job_digest"]
	_, b := o["batch_root"]
	_, c := o["count"]
	return j || !(b || c)
}

func batchSubject(o map[string]any) bool { return !jobSubject(o) }

var approval = obj{members: m(
	"approval_id", req(tUUID),
	"role", req(enum("request", "approve")),
	"subject", req(obj{members: m(
		"job_digest", only(jobSubject, tDigest),
		"batch_root", only(batchSubject, tDigest),
		"count", only(batchSubject, between(1, 10000)),
	)}),
	"user_id", req(tUUID), "created_at", req(tTime), "expires_at", req(tTime),
	"outside_window", onlyOpt(is("role", "approve"), tBool),
), rules: []rule{func(o map[string]any, p string) (string, bool) {
	c, e := num(o, "created_at"), num(o, "expires_at")
	if e <= c || e > c+86400 {
		return fail(p + "/expires_at")
	}
	return pass()
}}}

var constraint = obj{members: m( // N64: only the narrowing keys
	"enum", opt(arr{item: tText, min: 1, unique: true}), "pattern", opt(tText), "min", opt(anyInt()), "max", opt(anyInt()),
	"max_len", opt(between(1, 4096)), "max_items", opt(between(1, 256)),
)}

var standingApproval = obj{members: m(
	"standing_id", req(tUUID), "valid_from", req(tTime), "valid_until", req(tTime),
	"tasks", req(nonEmptyList(obj{members: m("task_id", req(tTaskID),
		"task_digests", opt(arr{item: tDigest, min: 1, unique: true}),
		"param_constraints", opt(mapT{key: tParam, val: constraint}))})),
	"device_classes", opt(set(tName)), "device_ids", opt(set(tUUID)), "window_ids", opt(set(tName)),
	"max_jobs_per_device_per_day", req(tPos), "purpose", req(tName),
), rules: []rule{
	func(o map[string]any, p string) (string, bool) {
		f, u := num(o, "valid_from"), num(o, "valid_until")
		if u <= f || u > f+90*86400 {
			return fail(p + "/valid_until")
		}
		return pass()
	},
	func(o map[string]any, p string) (string, bool) {
		c, _ := o["device_classes"].([]any)
		d, _ := o["device_ids"].([]any)
		if len(c) == 0 && len(d) == 0 {
			return fail(p + "/device_classes")
		}
		return pass()
	},
}}

var settings = obj{members: m(
	"device_id", req(tUUID), "settings_version", req(tPos), "issued_at", req(tTime),
	"maintenance_window_ids", req(set(tName)),
	"reboot", opt(obj{members: m("warn_s", req(tNonNeg), "postpone_max", req(tNonNeg),
		"required_services", req(list(tName)), "checkin_timeout_s", req(tNonNeg))}),
	"collectors", req(mapT{key: tColl, val: tPos}),
	"scan_interval_s", req(tPos), "buffer", req(tBuffer), "log_filter_set", req(tDigest),
	"update_source", opt(enum("respect", "mmp")),
	"start_margin_s", opt(mapT{key: tAction, val: tNonNeg}),
)}

var cancel = obj{members: m("device_id", req(tUUID), "job_ids", req(arr{item: tUUID, min: 1, unique: true}), "issued_at", req(tTime))}

// ---- 5.13 executor-signed types

// enrollProof is ENROLL_PROOF (Common 10.1, review finding #3): the executor's signature binding its key to the
// agent's CSR and the enrollment token, so a token holder can't enroll with another device's executor key.
var enrollProof = obj{members: m("csr_spki_sha256", req(tDigest), "token_sha256", req(tDigest))}

func stateIn(states ...string) func(map[string]any) bool {
	return func(o map[string]any) bool {
		s, _ := o["state"].(string)
		return contains(states, s)
	}
}

var result = obj{members: m(
	"job_id", req(tUUID), "run_id", req(tUUID), "device_id", req(tUUID), "task_digest", req(tDigest), "job_digest", req(tDigest),
	"boot", req(tBoot),
	"started_boot", only(stateIn("finished", "failed", "interrupted"), tBoot), // R153, N65
	"state", req(enum("queued", "finished", "failed", "interrupted", "refused", "expired", "cancelled")),
	"refusal_code", member{pres: func(o map[string]any) presence { // N66
		switch {
		case stateIn("refused")(o):
			return required
		case stateIn("failed", "expired")(o):
			return optional
		}
		return forbidden
	}, sch: pat(`E_[A-Z_]+`)},
	"exit_code", opt(anyInt()), "started_at", opt(tTime), "finished_at", opt(tTime),
	"stdout", req(tText), "stderr", req(tText),
	"stdout_truncated", req(tBool), "stderr_truncated", req(tBool), "output_reduced", req(tBool),
	"structured", onlyOpt(func(o map[string]any) bool { return !stateIn("queued", "refused", "expired", "cancelled")(o) }, anyObj{}), // N91
	"structured_error", onlyOpt(func(o map[string]any) bool { // N89: a failed run whose result file was invalid
		_, has := o["structured"]
		return stateIn("failed")(o) && !has
	}, enum("too_large", "invalid_json", "not_object", "schema")), // N94: a built-in result that failed its own schema
	"termination", onlyOpt(stateIn("failed"), enum("timeout", "killed")), // N89: Common 5.4.3
	"reboot_required", only(stateIn("finished"), tBool), // N98: set by the executor
	"output_error", opt(obj{members: m("stream", req(enum("stdout", "stderr", "result")),
		"reason", req(enum("symlink", "not_regular", "links", "owner", "open")))}),
), rules: []rule{func(o map[string]any, p string) (string, bool) { // N98: exit 3010/1641 means a reboot is required
	if code, has := o["exit_code"].(int64); has && (code == 3010 || code == 1641) && o["reboot_required"] == false {
		return fail(p + "/reboot_required")
	}
	return pass()
}}}

var repo = obj{members: m( // N67
	"id", req(tName), "manager", req(enum("apt", "dnf", "zypper")), "url", req(tName), "revision", req(tNonNeg),
	"revision_source", req(enum("revision", "timestamp", "date")), "signed_metadata", req(tBool),
	"class", req(enum("update", "static", "unknown")), "age_s", req(tNonNeg), "freshness_flags", opt(list(tName)),
)}

var inventory = obj{members: m(
	"device_id", req(tUUID), "seq", req(tPos), "kind", req(enum("full", "delta")),
	"base_seq", only(is("kind", "delta"), tPos),
	"collected_at", req(tTime), "boot", req(tBoot),
	"sections", req(obj{members: m( // N67: only the shapes the spec gives are checked
		"os", opt(anyObj{}), "packages", opt(list(anyT{})), "updates", opt(anyObj{}),
		"reboot_pending", opt(obj{members: m("pending", req(tBool), "sources", req(list(tName)))}),
		"update_source", opt(anyObj{}), "repos", opt(list(repo)), "programs", opt(list(anyT{})), "services", opt(list(anyT{})),
	)}),
), rules: []rule{func(o map[string]any, p string) (string, bool) {
	if o["kind"] == "delta" && num(o, "base_seq") >= num(o, "seq") {
		return fail(p + "/base_seq")
	}
	return pass()
}}}

var logbatch = obj{members: m( // N68 as decided 18 Nov
	"device_id", req(tUUID), "seq", req(tPos), "filter_set", req(tDigest),
	"entries", req(list(obj{members: m("ts", req(tTime), "source", req(tName),
		"level", req(enum("debug", "info", "warning", "error", "critical")),
		"message", req(tText),
		"fields", req(mapT{key: pat(`[A-Za-z_][A-Za-z0-9_.-]{0,63}`), val: strT{maxBytes: 1024}, max: 32}))})), // N73
	"dropped_count", req(tNonNeg),
	"dropped", req(tNonNeg), // entries dropped at the daily cap since the previous batch; counters are required
)}

// notAbove: o[a] <= o[b]; the failing path is a.
func notAbove(a, b string) rule {
	return func(o map[string]any, p string) (string, bool) {
		if num(o, a) > num(o, b) {
			return fail(p + "/" + a)
		}
		return pass()
	}
}

// loadOrCPU: Linux reports load, Windows cpu_percent; the sample carries no OS, so exactly one of the two (N69).
func loadOrCPU(o map[string]any, p string) (string, bool) {
	_, l := o["load"]
	_, c := o["cpu_percent"]
	switch {
	case l && c:
		return fail(p + "/cpu_percent")
	case !l && !c:
		return fail(p + "/load")
	}
	return pass()
}

// healthSample is health.collect's result (5.14); HEALTH adds device_id and seq (5.13, R164). N69 as decided 18 Nov.
func healthSample(extra ...any) obj {
	return obj{members: m(append([]any{
		"collected_at", req(tTime), "boot", req(tBoot),
		"load", opt(obj{members: m("x100_1m", req(tNonNeg), "x100_5m", req(tNonNeg), "x100_15m", req(tNonNeg))}),
		"cpu_percent", opt(between(0, 100)),
		"memory", req(obj{members: m("total_bytes", req(tNonNeg), "available_bytes", req(tNonNeg)),
			rules: []rule{notAbove("available_bytes", "total_bytes")}}),
		"disks", req(arr{max: 64, item: obj{members: m("mount", req(tName), "total_bytes", req(tNonNeg), "free_bytes", req(tNonNeg)),
			rules: []rule{notAbove("free_bytes", "total_bytes")}}}),
		"uptime_s", req(tNonNeg), "services", req(list(tSvcActiv)), "time_sync", req(tTimeSync),
	}, extra...)...), rules: []rule{loadOrCPU}}
}

var health = healthSample("device_id", req(tUUID), "seq", req(tPos))

var status = obj{members: m(
	"device_id", req(tUUID), "seq", req(tPos), "client_version", req(tName),
	"executor_key", req(obj{members: m("key_id", req(tKID), "alg", req(tAlg)), rules: keyRules("")}),
	"outbox", req(obj{members: m("items", req(tNonNeg), "bytes", req(tNonNeg), "dropped_logs", req(tNonNeg), "rejected", req(tNonNeg))}),
	"queued_jobs", req(obj{
		members: m("count", req(tNonNeg), "ids", req(arr{item: tUUID, max: 1000, unique: true}), "truncated", req(tBool)),
		rules: []rule{
			func(o map[string]any, p string) (string, bool) {
				if int64(len(o["ids"].([]any))) > num(o, "count") {
					return fail(p + "/ids")
				}
				return pass()
			},
			func(o map[string]any, p string) (string, bool) { // D27: up to 1,000 ids, truncated when there are more
				n := len(o["ids"].([]any))
				tr := o["truncated"] == true
				if tr != (num(o, "count") > int64(n)) || tr && n != 1000 {
					return fail(p + "/truncated")
				}
				return pass()
			},
		},
	}),
	"executor_time", req(tTime), "time_sync", req(tTimeSync),
	"held", req(obj{members: m("policy", req(tNonNeg), "baseline", req(tNonNeg), "record", req(tNonNeg), // N70
		"catalog", req(tNonNeg), "revocation", req(tNonNeg), "settings", req(tNonNeg))}),
	"time_high_water", req(tTime), "isolation_ok", req(tBool), "boot", req(tBoot),
	"warnings", req(set(tWarning)),
	"catalog_missing", req(tNonNeg), // N70: missing catalog item digests
	"key_storage", req(enum("tpm", "software")), // N70: where the agent TLS key lives
	// N72, N74, N90: present exactly when warnings holds W_ISOLATION_UNAVAILABLE; distinct reasons of Client 6.4 and 2.1.2.
	"isolation_reasons", only(func(o map[string]any) bool {
		ws, _ := o["warnings"].([]any)
		for _, w := range ws {
			if w == "W_ISOLATION_UNAVAILABLE" {
				return true
			}
		}
		return false
	}, arr{item: isolationReason, min: 1, max: len(isolationReason.enum), unique: true}),
	// N145 (20 Nov): JOBs refused at intake authentication (Client 5.3 step 1), which the executor never journals:
	// object digest (or SHA-256 of the raw envelope), refusal code, time. Absent when none; 1–100 entries; no job_id.
	"intake_rejected", opt(arr{item: obj{members: m("digest", req(tDigest), "code", req(pat(`E_[A-Z_]+`)), "at", req(tTime))},
		min: 1, max: 100}),
), rules: []rule{uniqueMember("intake_rejected", "digest")}}

// uniqueMember: no two entries of the list share the member (N145: repeats are removed); the failing path is the
// later entry's member.
func uniqueMember(list, name string) rule {
	return func(o map[string]any, p string) (string, bool) {
		items, _ := o[list].([]any)
		seen := map[any]bool{}
		for i, it := range items {
			v := it.(map[string]any)[name]
			if seen[v] {
				return fail(fmt.Sprintf("%s/%s/%d/%s", p, list, i, name))
			}
			seen[v] = true
		}
		return pass()
	}
}

// N72, N90: one reason per self-test row of Client v0.26 6.4 (and 2.1.2); the two-run rows share run_separation,
// the two MMPExecutor firewall rows share firewall_executor.
var isolationReason = enum("cgroup_v2", "selinux_label", "filter_baseline", "ip_filter_deny", "ip_filter_allow", "unprivileged_write", "run_separation", "root_profile", "hardlinks", "unix_socket", "egress_owner_check", "firewall_executor", "firewall_mmp_ro", "s4u_logon", "pipe_owner")

// ---- 5.14 built-in structured results

var serviceStatus = obj{members: m(
	"collected_at", req(tTime), "boot", req(tBoot),
	"services", req(arr{min: 1, max: 50, item: obj{
		members: m(
			"name", req(pat(`([A-Za-z0-9@._:-]{1,256})|([A-Za-z0-9 ._-]{1,256})`)),
			"exists", req(tBool),
			"state", req(enum("running", "stopped", "failed", "starting", "stopping", "unknown")),
			"since", opt(tTime), "enabled", opt(tName),
			"start_type", opt(enum("auto", "delayed-auto", "manual", "disabled")),
			"main_pid", opt(tNonNeg), "exit_code", opt(anyInt()),
		),
		rules: []rule{func(o map[string]any, p string) (string, bool) { // a missing service is state unknown
			if o["exists"] == false && o["state"] != "unknown" {
				return fail(p + "/state")
			}
			return pass()
		}},
	}}),
)}

// systemReboot (Common 5.14; N224): a finished reboot has boot_after and post_reboot_services; a failed one may carry
// structured with a reason instead (not_rebooted: no new boot by the deadline; refused_by_os: the OS refused the
// restart), and then neither of them.
var systemReboot = obj{members: m("boot_before", req(tBoot), "boot_after", only(noReason, tBoot), "requested_at", req(tTime),
	"post_reboot_services", only(noReason, list(tSvcActiv)), "reason", opt(enum(RebootReasons...)))}

// RebootReasons are the system.reboot failure reasons (N224).
var RebootReasons = []string{"not_rebooted", "refused_by_os"}

func noReason(o map[string]any) bool { _, has := o["reason"]; return !has }

var wingetUpgrade = obj{members: m("package_id", req(tWinget), "version_before", req(tText), "version_after", req(tText),
	"installer_type", req(enum("msi", "wix", "exe")), "installer_sha256", req(tHex64), "index_version", req(tName),
	"exit_code", req(anyInt()), "reboot_required", req(tBool))}
