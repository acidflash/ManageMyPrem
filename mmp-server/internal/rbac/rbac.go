// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package rbac is rbac.Allowed (LLD Server 8.2), the part slice 2b needs: allow-only permissions from direct role
// bindings, each an action with a task scope (* or a task_id) and a device scope (* or a device ID). Device groups,
// task tags, OIDC group bindings, the effective-permissions report and the self-escalation checks for role changes
// come with the GUI and groups (backlog N164). Slice 11b adds the OIDC group bindings (source oidc_group, recomputed
// by package oidc), the totp-level check on binding (8.1) and audited bind/unbind.
package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// Actions used in slice 2b.
const (
	Approve     = "approve"      // sign approvals and device records, register approver keys
	Run         = "run"          // create jobs
	ManageUsers = "manage-users" // users, roles, registration codes
	// ManageDevices: enrollment tokens, approving and rejecting enrollments (LLD Server 5.1, slice 5).
	ManageDevices = "manage-devices"
	// Author: build TASK and CONFIG_ITEM drafts in the GUI, create their signing requests for mmp-sign and hand the
	// signed files back (the builder, decided 1 Dec 2026). It signs nothing: what counts is the catalog signers'
	// signatures, which the import verifies.
	Author = "author"
)

// Default roles, created by EnsureDefaults.
var Defaults = map[string][]string{
	"admin":    {Approve, Run, ManageUsers, ManageDevices, Author},
	"approver": {Approve},
	"operator": {Run},
}

// EnsureDefaults creates the default roles (all tasks, all devices) if they are missing.
func EnsureDefaults(ctx context.Context, d *sql.DB) error {
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		for role, actions := range Defaults {
			if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO roles (role_id, description) VALUES (?, ?)", role, "default role "+role); err != nil {
				return err
			}
			for _, a := range actions {
				if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO role_permissions (role_id, action, task_scope, device_scope) VALUES (?, ?, '*', '*')", role, a); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// StepUpActions are the actions behind the step-up actions of HLD 4.1 (trust, catalog, approver and CA changes, user
// and role administration, approving): they need a WebAuthn-level session, so an account that can only reach the
// totp level (an OIDC user of a provider whose required claims don't assert phishing-resistant MFA) can't hold a role
// with any of them; this is enforced when roles are bound (LLD Server 8.1).
var StepUpActions = []string{Approve, ManageUsers, ManageDevices, Author}

// ErrNeedsWebAuthn: the role holds a step-up action and the principal can only sign in at the totp level.
var ErrNeedsWebAuthn = errors.New("rbac: the role holds approve, manage-users, manage-devices or author, which need WebAuthn-level sign-in; this account (or provider) signs in at the totp level")

// RoleNeedsStepUp reports whether the role holds a step-up action.
func RoleNeedsStepUp(ctx context.Context, q db.Querier, role string) (bool, error) {
	var n int
	args := []any{role}
	for _, a := range StepUpActions {
		args = append(args, a)
	}
	err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM role_permissions WHERE role_id = ? AND action IN (?"+strings.Repeat(", ?", len(StepUpActions)-1)+")",
		args...).Scan(&n)
	return n > 0, err
}

// RoleExists reports whether the role exists.
func RoleExists(ctx context.Context, q db.Querier, role string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM roles WHERE role_id = ?", role).Scan(&n)
	return n > 0, err
}

// TOTPOnly reports whether the user can only reach the totp level: an OIDC user whose provider isn't marked
// phishing-resistant (webauthnProviders lists the providers that are). Local users sign in with WebAuthn.
func TOTPOnly(ctx context.Context, q db.Querier, userID string, webauthnProviders []string) (bool, error) {
	var kind, provider string
	err := q.QueryRowContext(ctx, `SELECT u.kind, COALESCE(i.provider, '') FROM users u LEFT JOIN oidc_identities i ON i.user_id = u.user_id
		WHERE u.user_id = ?`, userID).Scan(&kind, &provider)
	if err != nil {
		return false, err
	}
	if kind != "oidc" {
		return false, nil
	}
	for _, p := range webauthnProviders {
		if p == provider {
			return false, nil
		}
	}
	return true, nil
}

// Bind gives a user a role (direct binding). Use BindChecked where the user may be an OIDC user.
func Bind(ctx context.Context, q db.Querier, userID, role string) error {
	ok, err := RoleExists(ctx, q, role)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("rbac: no role %s", role)
	}
	_, err = q.ExecContext(ctx, "INSERT IGNORE INTO role_bindings (principal_kind, principal_id, role_id, source) VALUES ('user', ?, ?, 'direct')", userID, role)
	return err
}

// BindChecked is Bind with the totp-level check (8.1) and an audit record. An existing oidc_group binding of the
// same role becomes direct (it then survives the loss of the group).
func BindChecked(ctx context.Context, tx *sql.Tx, userID, role, actor string, webauthnProviders []string) error {
	ok, err := RoleExists(ctx, tx, role)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("rbac: no role %s", role)
	}
	step, err := RoleNeedsStepUp(ctx, tx, role)
	if err != nil {
		return err
	}
	if step {
		totp, err := TOTPOnly(ctx, tx, userID, webauthnProviders)
		if err != nil {
			return err
		}
		if totp {
			return ErrNeedsWebAuthn
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO role_bindings (principal_kind, principal_id, role_id, source) VALUES ('user', ?, ?, 'direct')
		ON DUPLICATE KEY UPDATE source = 'direct'`, userID, role); err != nil {
		return err
	}
	return audit.Append(ctx, tx, actor, "role_binding.add", userID, map[string]any{"role": role, "source": "direct"})
}

// Unbind removes a direct or group binding of a user (an oidc_group binding comes back at the next sign-in or
// sync while the group mapping and membership last).
func Unbind(ctx context.Context, tx *sql.Tx, userID, role, actor string) error {
	res, err := tx.ExecContext(ctx, "DELETE FROM role_bindings WHERE principal_kind = 'user' AND principal_id = ? AND role_id = ?", userID, role)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("rbac: the user has no role %s", role)
	}
	return audit.Append(ctx, tx, actor, "role_binding.remove", userID, map[string]any{"role": role})
}

// Role is a role with its permissions.
type Role struct {
	ID, Description string
	Permissions     []string // action task_scope device_scope
}

// Roles lists the roles.
func Roles(ctx context.Context, q db.Querier) ([]Role, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.role_id, r.description, COALESCE(p.action, ''), COALESCE(p.task_scope, ''), COALESCE(p.device_scope, '')
		FROM roles r LEFT JOIN role_permissions p ON p.role_id = r.role_id ORDER BY r.role_id, p.action, p.task_scope, p.device_scope`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Role
	for rows.Next() {
		var id, desc, a, ts, ds string
		if err := rows.Scan(&id, &desc, &a, &ts, &ds); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != id {
			out = append(out, Role{ID: id, Description: desc})
		}
		if a != "" {
			out[len(out)-1].Permissions = append(out[len(out)-1].Permissions, a+" task:"+ts+" device:"+ds)
		}
	}
	return out, rows.Err()
}

// Binding is a role_bindings row of a user.
type Binding struct {
	UserID, UserName, Role, Source string
}

// Bindings lists the user bindings (all users when userID is empty).
func Bindings(ctx context.Context, q db.Querier, userID string) ([]Binding, error) {
	rows, err := q.QueryContext(ctx, `SELECT b.principal_id, COALESCE(u.display_name, ''), b.role_id, b.source FROM role_bindings b
		LEFT JOIN users u ON u.user_id = b.principal_id WHERE b.principal_kind = 'user' AND (? = '' OR b.principal_id = ?)
		ORDER BY u.display_name, b.role_id`, userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Binding
	for rows.Next() {
		var b Binding
		if err := rows.Scan(&b.UserID, &b.UserName, &b.Role, &b.Source); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// AllowedAt is Allowed for a request in a session signed in at level (webauthn or totp; N333): approve,
// manage-users, manage-devices and author (StepUpActions) count only in a webauthn-level session, whatever the bindings
// say. It is evaluated per request, so a binding added later (sync, mapping, admin) never raises a lower session.
func AllowedAt(ctx context.Context, q db.Querier, level, userID, action, taskID string, devices []string) (bool, string, error) {
	if level != "webauthn" && NeedsWebAuthn(action) {
		return false, action + " needs a webauthn-level sign-in (this session is " + level + ")", nil
	}
	return Allowed(ctx, q, userID, action, taskID, devices)
}

// NeedsWebAuthn reports whether action is one of StepUpActions.
func NeedsWebAuthn(action string) bool {
	for _, a := range StepUpActions {
		if a == action {
			return true
		}
	}
	return false
}

// DroppedRoles are the user's bound roles that hold a step-up action: in a totp-level session their step-up
// permissions are absent (N333).
func DroppedRoles(ctx context.Context, q db.Querier, userID string) ([]string, error) {
	bs, err := Bindings(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, b := range bs {
		step, err := RoleNeedsStepUp(ctx, q, b.Role)
		if err != nil {
			return nil, err
		}
		if step {
			out = append(out, b.Role)
		}
	}
	return out, nil
}

// Allowed reports whether the user may do action on the task for every device (8.2), from the bindings alone (no
// session: mmp-admin, registration codes). Requests in a session use AllowedAt. An empty task or device list
// means "any": the user holds the action for some task, or some device.
func Allowed(ctx context.Context, q db.Querier, userID, action, taskID string, devices []string) (bool, string, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.task_scope, p.device_scope FROM role_bindings b JOIN role_permissions p ON p.role_id = b.role_id
		JOIN users u ON u.user_id = b.principal_id WHERE b.principal_kind = 'user' AND b.principal_id = ? AND p.action = ? AND u.state = 'active'`,
		userID, action)
	if err != nil {
		return false, "", err
	}
	defer rows.Close()
	type perm struct{ task, device string }
	var perms []perm
	for rows.Next() {
		var p perm
		if err := rows.Scan(&p.task, &p.device); err != nil {
			return false, "", err
		}
		perms = append(perms, p)
	}
	if err := rows.Err(); err != nil {
		return false, "", err
	}
	if len(perms) == 0 {
		return false, "no binding grants " + action, nil
	}
	if len(devices) == 0 {
		devices = []string{""}
	}
	for _, dev := range devices {
		ok := false
		for _, p := range perms {
			if (p.task == "*" || taskID == "" || p.task == taskID) && (p.device == "*" || dev == "" || p.device == dev) {
				ok = true
				break
			}
		}
		if !ok {
			return false, fmt.Sprintf("%s not granted on task %s, device %s", action, taskID, dev), nil
		}
	}
	return true, "", nil
}
