// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package db

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Least-privilege database accounts by grants (LLD Server 3.5, R241, N154, decided 21 Nov; built in slice 12):
//
//   - run time (mmp-server serve and worker, mmp-admin): SELECT on every table; INSERT where rows are added;
//     column-level UPDATE only on the columns that change; DELETE only on working tables. It can't change or remove
//     audit rows, job results or trust objects, and can't run DDL;
//   - retention (the worker's retention role): DELETE only on the tables with retention (raw logs), plus what the
//     prune needs to read and the devices.log_retired_seq mark (R147);
//   - migration (mmp-server migrate): DDL on the MMP schema, triggers included.
//
// The triggers of migration 0018 refuse UPDATE and DELETE on audit_log and job_results for every account, the
// migration account included (Server 3.5's optional triggers, decided 26 Nov). Retention of audit rows
// drops whole partitions (11.2), which triggers don't see.
//
// After every migration that adds a table or a column that changes, update RunTime/Retention here and re-apply the
// grants (mmp-admin db grants | mariadb). TestGrantsCoverSchema checks that every table has an entry.

// TableGrant is what an account may do with one table besides SELECT.
type TableGrant struct {
	Table  string
	Insert bool
	Delete bool
	Update []string // columns; nil: none
}

// RunTime is the run-time account's write grants (SELECT is on the whole schema). Taken from every INSERT, UPDATE,
// REPLACE and DELETE in the server and mmp-admin (slice 12 scan, the slice-12 build notes); REPLACE needs INSERT and DELETE.
var RunTime = []TableGrant{
	{Table: "alerts", Insert: true, Update: []string{"state"}},
	{Table: "approvals", Insert: true},
	{Table: "artifacts", Insert: true},
	{Table: "audit_log", Insert: true}, // append-only (trigger)
	{Table: "auth_challenges", Insert: true, Delete: true, Update: []string{"nonce", "used_at"}},
	{Table: "batch_proofs", Insert: true},
	{Table: "batches", Insert: true, Update: []string{"state"}},
	{Table: "builder_drafts", Insert: true, Update: []string{"add_to_catalog", "base_generation", "catalog_digest", "item_id", "name",
		"object_digest", "outcome", "payload", "request", "schedule_moves", "state", "updated_at", "updated_by", "version"}},
	{Table: "cancels", Insert: true, Update: []string{"last_sent_at"}},
	{Table: "catalog_active", Insert: true},
	{Table: "catalog_items", Insert: true, Update: []string{"first_generation"}},
	{Table: "change_log", Insert: true, Delete: true}, // working table: pruned by the long-poll
	{Table: "credential_counters", Insert: true, Update: []string{"last_approval_at", "max_sign_count"}},
	{Table: "device_certs", Insert: true, Update: []string{"first_used_at", "revoked_at", "state"}},
	{Table: "device_record_drafts", Insert: true, Update: []string{"state"}},
	{Table: "device_records", Insert: true},
	{Table: "device_settings", Insert: true},
	{Table: "device_tags", Insert: true, Delete: true},
	{Table: "devices", Insert: true, Update: []string{"boot_changed_at", "boot_id", "classes", "client_version", "drift_s", "held",
		"isolation_reasons", "key_storage", "last_seen_at", "log_retired_seq", "os_family", "protocol", "record_version", "seq_health",
		"seq_inventory", "seq_status", "state"}},
	{Table: "enrollment_tokens", Insert: true, Update: []string{"attempts", "revoked_at", "revoked_by", "used_at"}},
	{Table: "enrollments", Insert: true, Update: []string{"cert_der", "cert_serial", "decided_at", "decided_by", "device_id",
		"record_version", "state"}},
	{Table: "groups", Insert: true, Delete: true, Update: []string{"group_id", "name", "priority", "rule", "settings", "updated_at", "updated_by"}}, // ON DUPLICATE KEY UPDATE needs the inserted columns,
	{Table: "health_latest", Insert: true, Delete: true},    // REPLACE: the latest row per device
	{Table: "inventory_latest", Insert: true, Delete: true}, // REPLACE
	{Table: "intake_rejections", Insert: true},
	{Table: "inventory_seen", Insert: true},
	{Table: "job_results", Insert: true}, // append-only (trigger)
	{Table: "jobs", Insert: true, Update: []string{"artifact_offered_at", "cancel_id", "cancel_requested_by", "delivery_count",
		"held_for_job", "last_delivered_at", "refusal_code", "state"}},
	{Table: "log_batches", Insert: true},
	{Table: "log_entries", Insert: true},
	{Table: "longpoll_sessions", Insert: true, Update: []string{"device_id", "node_id", "session_id", "started_at"}},
	{Table: "oidc_group_mappings", Insert: true, Delete: true},
	{Table: "oidc_identities", Insert: true, Delete: true, Update: []string{"directory_id", "last_groups", "last_login_at",
		"last_sync_at", "username"}},
	{Table: "policy_approvers", Insert: true},
	{Table: "recovery_devices", Insert: true, Delete: true, Update: []string{"device_id", "objects", "uploaded_at"}},
	{Table: "recovery_objects", Insert: true, Delete: true, Update: []string{"error", "state", "updated_at"}},
	{Table: "recovery_state", Insert: true, Delete: true, Update: []string{"active", "finished_at", "finished_by"}}, // REPLACE
	{Table: "registration_codes", Insert: true, Delete: true, Update: []string{"expires_at", "used_at"}},
	{Table: "results_quarantine", Insert: true, Delete: true, Update: []string{"reason"}}, // promoted rows leave
	{Table: "revocation_checkpoints", Insert: true, Update: []string{"passed_at"}},
	{Table: "revoked", Insert: true, Update: []string{"revocation_seq"}},
	{Table: "role_bindings", Insert: true, Delete: true, Update: []string{"principal_id", "principal_kind", "role_id", "source"}},
	{Table: "role_permissions", Insert: true},
	{Table: "roles", Insert: true},
	{Table: "rollout_devices", Insert: true, Update: []string{"class", "deadline", "final", "first_passed_at", "job_id", "reasons",
		"reboot_job_id", "reboot_note"}},
	{Table: "rollout_rings", Insert: true, Update: []string{"batch_id", "end_evaluated", "started_at", "state", "stop_overridden",
		"wait_ends_at"}},
	{Table: "rollouts", Insert: true, Update: []string{"current_ring", "last_error", "state", "updated_at"}},
	{Table: "schedules", Insert: true, Delete: true, Update: []string{"enabled", "last_error", "params", "rrule", "rule",
		"standing_id", "task_digest", "tz", "validity_s", "window_id"}},
	{Table: "schema_version"},
	{Table: "sessions", Insert: true, Delete: true, Update: []string{"last_seen_at"}},
	{Table: "standing_approvals", Insert: true, Update: []string{"activated_at", "approvers", "envelope", "revoked_at", "revoked_by", "state"}},
	{Table: "status_reports", Insert: true},
	{Table: "task_replacement_jobs", Insert: true},
	{Table: "task_replacements", Insert: true, Update: []string{"applied_at", "state", "summary"}},
	{Table: "trust_objects", Insert: true},
	{Table: "users", Insert: true, Delete: true, Update: []string{"last_seen_at", "review_flag", "state"}},
	{Table: "webauthn_credentials", Insert: true, Delete: true, Update: []string{"in_policy_version", "sign_count"}},
}

// Retention is the retention account's grants: raw logs (3.6) and what the prune reads (ingest.PruneLogs).
var Retention = []TableGrant{
	{Table: "log_batches", Delete: true},
	{Table: "log_entries", Delete: true},
	{Table: "devices", Update: []string{"log_retired_seq"}},
}

// RetentionSelect are the tables the retention account may read.
var RetentionSelect = []string{"devices", "log_batches", "log_entries", "schema_version"}

var account = regexp.MustCompile(`^'?([A-Za-z0-9_]{1,32})'?@'?([A-Za-z0-9_.%:-]{1,255})'?$`)
var schemaName = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// Account parses user@host into the quoted form 'user'@'host'.
func Account(s string) (string, error) {
	m := account.FindStringSubmatch(s)
	if m == nil {
		return "", fmt.Errorf("db: account %q: want user@host (letters, digits, _; host also . %% : -)", s)
	}
	return "'" + m[1] + "'@'" + m[2] + "'", nil
}

// GrantsSQL is the grants script for the three accounts on schema db (any of them may be empty to leave it out).
// It revokes what each account had on the schema first, so running it again after a migration gives exactly these
// grants. It doesn't create accounts or set passwords: that stays with the administrator (CREATE USER ...
// IDENTIFIED BY, with a password nobody types into a chat).
func GrantsSQL(schema, runTime, retention, migrate string) (string, error) {
	if !schemaName.MatchString(schema) {
		return "", fmt.Errorf("db: schema name %q", schema)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "-- MMP database grants (LLD Server 3.5, N154), schema %s, schema version %d.\n", schema, Version())
	fmt.Fprintf(&b, "-- Re-apply after every mmp-server migrate. Accounts must exist (CREATE USER ... IDENTIFIED BY ...).\n")
	q := "`" + schema + "`"
	revoke := func(acc string) {
		// Every privilege of the account (global, schema, table and column level) goes: the three accounts are
		// MMP's own and hold nothing else.
		fmt.Fprintf(&b, "REVOKE ALL PRIVILEGES, GRANT OPTION FROM %s;\n", acc)
	}
	tables := func(acc string, gs []TableGrant) {
		for _, g := range gs {
			var p []string
			if g.Insert {
				p = append(p, "INSERT")
			}
			if g.Delete {
				p = append(p, "DELETE")
			}
			if len(g.Update) > 0 {
				cols := append([]string(nil), g.Update...)
				sort.Strings(cols)
				p = append(p, "UPDATE ("+strings.Join(cols, ", ")+")")
			}
			if len(p) > 0 {
				fmt.Fprintf(&b, "GRANT %s ON %s.`%s` TO %s;\n", strings.Join(p, ", "), q, g.Table, acc)
			}
		}
	}
	if runTime != "" {
		acc, err := Account(runTime)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "\n-- Run time: SELECT on the schema; INSERT, column UPDATE and working-table DELETE per table.\n")
		revoke(acc)
		fmt.Fprintf(&b, "GRANT SELECT ON %s.* TO %s;\n", q, acc)
		tables(acc, RunTime)
	}
	if retention != "" {
		acc, err := Account(retention)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "\n-- Retention: raw logs only.\n")
		revoke(acc)
		for _, t := range RetentionSelect {
			fmt.Fprintf(&b, "GRANT SELECT ON %s.`%s` TO %s;\n", q, t, acc)
		}
		tables(acc, Retention)
	}
	if migrate != "" {
		acc, err := Account(migrate)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "\n-- Migration: DDL on the schema (mmp-server migrate only).\n")
		revoke(acc)
		fmt.Fprintf(&b, "GRANT ALL PRIVILEGES ON %s.* TO %s;\n", q, acc)
	}
	return b.String(), nil
}

// SplitScript splits a GrantsSQL script into its statements (one per line ending in ';'; comment lines dropped), for
// tools that run it on a pool without multiStatements.
func SplitScript(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "--") {
			continue
		}
		out = append(out, strings.TrimSuffix(l, ";"))
	}
	return out
}
