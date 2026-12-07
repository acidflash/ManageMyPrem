// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"context"
	"database/sql"
	"fmt"
	"html/template"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/db"
)

// This file is the "names first, IDs second" layer of the GUI (decided 29 Nov 2026): pages show the task's
// name, the host name, the rollout or schedule name and the user's display name; IDs and digests move to a short
// chip with a Copy button and to a "Technical details" box. States are shown as a plain phrase. Times are written
// as <time> elements in UTC; static/mmp.js rewrites them to the browser's time zone and the UTC value stays in
// data-utc, shown on hover with the word UTC in front of it.

// timeHTML writes Unix seconds as a <time> element. Its text is UTC, so the page is right without script.
func timeHTML(t int64, sec bool) template.HTML {
	if t == 0 {
		return "–"
	}
	u := time.Unix(t, 0).UTC()
	text, hover, attr := u.Format("2006-01-02 15:04 UTC"), u.Format("Mon 2 Jan 2006, 15:04"), ""
	if sec {
		text, hover, attr = u.Format("2006-01-02 15:04:05 UTC"), u.Format("Mon 2 Jan 2006, 15:04:05"), ` data-sec="1"`
	}
	return template.HTML(`<time class="t" datetime="` + u.Format(time.RFC3339) + `" data-utc="` + hover + `"` + attr + ` tabindex="0">` + text + `</time>`)
}

// timeLayouts are the forms the server's own queries and views write UTC times in; sec keeps the seconds.
var timeLayouts = []struct {
	layout string
	sec    bool
}{{"2006-01-02 15:04:05 UTC", true}, {"2006-01-02 15:04 UTC", false}, {"2006-01-02T15:04:05Z", false}, {time.RFC3339, false}}

// timeOfString turns one of the server's UTC time strings into a <time> element; anything else is shown as text.
func timeOfString(s string) template.HTML {
	for _, l := range timeLayouts {
		if t, err := time.Parse(l.layout, s); err == nil {
			return timeHTML(t.Unix(), l.sec)
		}
	}
	if s == "" || s == "-" {
		return "–"
	}
	return template.HTML(template.HTMLEscapeString(s))
}

// shortID shortens an ID or digest for a chip: the start and the end, which is where UUIDv7s made close together differ.
func shortID(s string) string {
	if i := strings.IndexByte(s, ':'); i >= 0 && i < 10 && len(s) > i+17 { // sha256:… and key IDs
		return s[:i+9] + "…" + s[len(s)-4:]
	}
	if len(s) > 14 {
		return s[:8] + "…" + s[len(s)-4:]
	}
	return s
}

type stateInfo struct{ Phrase, Tone string }

// states maps the stored state words to what the page says. Tone is one of ok, warn, bad, info, idle.
var states = map[string]stateInfo{
	// jobs
	"awaiting_approval": {"Needs approval", "warn"}, "ready": {"Waiting for the device", "idle"}, "delivered": {"Delivered", "info"},
	"queued": {"Queued on the device", "info"}, "cancel_pending": {"Cancelling", "warn"}, "finished": {"Finished", "ok"},
	"failed": {"Failed", "bad"}, "refused": {"Refused by the device", "bad"}, "cancelled": {"Cancelled", "idle"},
	"expired": {"Expired", "bad"}, "lost": {"Lost", "bad"}, "lapsed": {"Lapsed", "idle"}, "unknown": {"Unknown", "warn"},
	"interrupted": {"Interrupted", "bad"},
	// devices, certificates, enrollment, tokens
	"active": {"Active", "ok"}, "pending": {"Pending", "warn"}, "blocked": {"Blocked", "bad"}, "retired": {"Retired", "idle"},
	"revoked": {"Revoked", "bad"}, "rejected": {"Rejected", "bad"}, "valid": {"Valid", "ok"}, "used": {"Used", "idle"},
	"superseded": {"Superseded", "idle"}, "approved": {"Approved", "ok"}, "issued": {"Issued", "ok"},
	// rollouts, rings, device classes of a ring
	"paused": {"Paused", "warn"}, "stopped": {"Stopped", "bad"}, "completed": {"Completed", "ok"}, "aborted": {"Aborted", "bad"},
	"passed": {"Passed", "ok"}, "bad": {"Bad", "bad"}, "waiting": {"Waiting", "idle"}, "excluded": {"Excluded", "idle"},
	// standing approvals, alerts
	"not_yet_valid": {"Not yet valid", "idle"}, "open": {"Open", "warn"}, "acknowledged": {"Acknowledged", "idle"},
	"resolved": {"Resolved", "ok"},
	// the builder's drafts and signing requests
	"draft": {"Draft", "idle"}, "requested": {"Waiting for signature", "warn"}, "imported": {"Imported", "ok"},
	// severities and log levels
	"critical": {"Critical", "bad"}, "high": {"High", "bad"}, "error": {"Error", "bad"}, "warning": {"Warning", "warn"},
	"info": {"Info", "info"}, "notice": {"Notice", "info"}, "debug": {"Debug", "idle"},
}

func stateOf(s string) stateInfo {
	if x, ok := states[s]; ok {
		return x
	}
	if s == "" {
		return stateInfo{"–", "idle"}
	}
	p := strings.ReplaceAll(s, "_", " ")
	return stateInfo{strings.ToUpper(p[:1]) + p[1:], "idle"}
}

// refusals says the common refusal codes in words; the code itself is always shown next to it.
var refusals = map[string]string{
	"E_TASK_REVOKED": "The task has been revoked", "E_TASK_UNKNOWN": "The device doesn't hold this task", "E_TASK_INVALID": "The task or its parameters aren't valid",
	"E_EXPIRED": "The job was past its deadline", "E_NOT_YET": "The job isn't valid yet", "E_REPLAY": "The device has seen this job before",
	"E_CLOCK": "The device's clock is off", "E_ISOLATION": "The device's isolation checks failed", "E_ARTIFACT": "The artifact couldn't be fetched or checked",
	"E_APPROVAL_MISSING": "An approval is missing", "E_APPROVAL_INVALID": "An approval isn't valid", "E_APPROVAL_EXPIRED": "An approval has expired",
	"E_APPROVAL_ORIGIN": "An approval came from an origin the policy doesn't allow", "E_SAME_APPROVER": "Requester and approver must differ",
	"E_NO_WINDOW": "No maintenance window before the deadline", "E_START_MARGIN": "Too little time left in the maintenance window",
	"E_AFTER_JOB": "The job it waits for didn't finish as needed", "E_STALE_POLICY": "The device holds a newer policy than the job was made under",
	"E_SIG_JOB": "The job's signature didn't verify", "E_DEVICE": "The job is for another device", "E_INSTALLATION": "The job is for another installation",
	"E_UPDATE_FAILED_STATE": "The device is in the update-failed state", "E_REPO_STALE": "The package repository data is too old",
}

func refusalText(code string) string {
	if code == "" {
		return ""
	}
	if t, ok := refusals[code]; ok {
		return t + " (" + code + ")"
	}
	return code
}

// humanSeconds writes a duration for a result line: "48 s", "14 min", "2 h 5 min".
func humanSeconds(s int64) string { return humanDuration(s) }

func init() {
	funcs["ts"] = func(t int64) template.HTML { return timeHTML(t, false) }
	funcs["tsp"] = func(t *int64) template.HTML {
		if t == nil {
			return "–"
		}
		return timeHTML(*t, false)
	}
	funcs["tss"] = timeOfString
	funcs["short"] = shortID
	funcs["phrase"] = func(s string) string { return stateOf(s).Phrase }
	funcs["tone"] = func(s string) string { return stateOf(s).Tone }
	funcs["refusal"] = refusalText
	funcs["dur"] = humanSeconds
}

// ---- names of tasks, users, devices, rollouts, schedules, standing approvals

type taskName struct{ ID, Version, Name, Action, Risk string }

// taskNames caches what a task digest names: a digest never changes its content.
var taskNames sync.Map

func (s *Server) taskName(ctx context.Context, digest string) taskName {
	if v, ok := taskNames.Load(digest); ok {
		return v.(taskName)
	}
	var t taskName
	var env []byte
	if s.DB.QueryRowContext(ctx, "SELECT item_id, version, effective_risk, envelope FROM catalog_items WHERE digest = ?", digest).
		Scan(&t.ID, &t.Version, &t.Risk, &env) != nil {
		return taskName{ID: shortID(digest), Name: "Task " + shortID(digest)}
	}
	var p payload.Task
	if db.PayloadOf(env, &p) == nil {
		t.Name, t.Action = p.Name, p.Action
	}
	if t.Name == "" {
		t.Name = t.ID
	}
	taskNames.Store(digest, t)
	return t
}

// names resolves the IDs of one request to names, each looked up once.
type names struct {
	s   *Server
	ctx context.Context
	m   map[string]string
}

func (s *Server) names(ctx context.Context) *names {
	return &names{s: s, ctx: ctx, m: map[string]string{}}
}

func (n *names) lookup(key, query string, arg any) string {
	if v, ok := n.m[key]; ok {
		return v
	}
	var v sql.NullString
	n.s.DB.QueryRowContext(n.ctx, query, arg).Scan(&v)
	n.m[key] = v.String
	return v.String
}

func (n *names) user(id string) string {
	return n.lookup("u:"+id, "SELECT display_name FROM users WHERE user_id = ?", id)
}
func (n *names) host(id string) string {
	return n.lookup("d:"+id, "SELECT hostname_reported FROM devices WHERE device_id = ?", id)
}
func (n *names) rollout(id string) string {
	return n.lookup("r:"+id, "SELECT name FROM rollouts WHERE rollout_id = ?", id)
}
func (n *names) scheduleID(name string) string {
	return n.lookup("sn:"+name, "SELECT schedule_id FROM schedules WHERE name = ? ORDER BY created_at DESC LIMIT 1", name)
}
func (n *names) schedule(id string) string {
	return n.lookup("s:"+id, "SELECT name FROM schedules WHERE schedule_id = ?", id)
}
func (n *names) standing(id string) string {
	return n.lookup("st:"+id, "SELECT purpose FROM standing_approvals WHERE standing_id = ?", id)
}

// actor names who did something: a user's display name, "rollout <name>", "schedule <name>", a host name; other
// actors (sweep, server, …) as they are. The second value is where the name links to, if anywhere.
func (n *names) actor(a string) (string, string) {
	kind, rest, ok := strings.Cut(a, ":")
	if !ok {
		return a, ""
	}
	switch kind {
	case "user":
		if v := n.user(rest); v != "" {
			return v, ""
		}
	case "rollout":
		if v := n.rollout(rest); v != "" {
			return "rollout " + v, "/rollouts/" + rest
		}
	case "schedule":
		if id := n.scheduleID(rest); id != "" {
			return "schedule " + rest, "/schedules/" + id
		}
		return "schedule " + rest, ""
	case "device":
		if v := n.host(rest); v != "" {
			return v, "/devices/" + rest
		}
	}
	return a, ""
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ref names the object an alert or audit row points at, when it is a job, device, rollout, schedule, standing
// approval or batch: what it is called and where its page is. Unknown references come back empty.
func (n *names) ref(r string) (string, string) {
	if !uuidRe.MatchString(r) {
		return "", ""
	}
	if v, ok := n.m["ref:"+r]; ok {
		name, href, _ := strings.Cut(v, "\x00")
		return name, href
	}
	name, href := "", ""
	var a, b, c sql.NullString
	db := n.s.DB
	switch {
	case db.QueryRowContext(n.ctx, "SELECT task_digest, device_id, label FROM jobs WHERE job_id = ?", r).Scan(&a, &b, &c) == nil:
		name, href = "job: "+n.s.taskName(n.ctx, a.String).Name+" on "+n.host(b.String), "/jobs/"+r
		if c.String != "" {
			name = "job: " + c.String
		}
	case db.QueryRowContext(n.ctx, "SELECT hostname_reported FROM devices WHERE device_id = ?", r).Scan(&a) == nil:
		name, href = "device: "+a.String, "/devices/"+r
	case db.QueryRowContext(n.ctx, "SELECT name FROM rollouts WHERE rollout_id = ?", r).Scan(&a) == nil:
		name, href = "rollout: "+a.String, "/rollouts/"+r
	case db.QueryRowContext(n.ctx, "SELECT name FROM schedules WHERE schedule_id = ?", r).Scan(&a) == nil:
		name, href = "schedule: "+a.String, "/schedules/"+r
	case db.QueryRowContext(n.ctx, "SELECT purpose FROM standing_approvals WHERE standing_id = ?", r).Scan(&a) == nil:
		name, href = "standing approval: "+a.String, "/standing/"+r
	case db.QueryRowContext(n.ctx, "SELECT task_digest, count, label FROM batches WHERE batch_id = ?", r).Scan(&a, &b, &c) == nil:
		name, href = "batch: "+n.s.taskName(n.ctx, a.String).Name+" on "+b.String+" devices", "/batches/"+r
		if c.String != "" {
			name = "batch: " + c.String
		}
	case db.QueryRowContext(n.ctx, "SELECT hostname_reported FROM enrollments WHERE enrollment_id = ?", r).Scan(&a) == nil:
		name = "enrollment: " + a.String
	case db.QueryRowContext(n.ctx, "SELECT display_name FROM users WHERE user_id = ?", r).Scan(&a) == nil:
		name = "user: " + a.String
	}
	n.m["ref:"+r] = name + "\x00" + href
	return name, href
}

// partOf says what a job belongs to, from its origin: the rollout and ring, the schedule, or a batch.
func (n *names) partOf(origin, originRef, createdBy, batch string) (text, href, sub string) {
	switch origin {
	case "rollout":
		p := strings.Split(originRef, ":") // rollout:<id>:ring:<n>[:reboot[:…]]
		if len(p) >= 4 {
			text, href, sub = "Rollout: "+n.rollout(p[1]), "/rollouts/"+p[1], "ring "+p[3]
			if len(p) > 4 && p[4] == "reboot" {
				sub += ", restart after the install"
			}
			return
		}
	case "schedule":
		name := strings.TrimPrefix(createdBy, "schedule:")
		text = "Schedule: " + name
		if id := n.scheduleID(name); id != "" {
			href = "/schedules/" + id
		}
		return
	}
	if batch != "" {
		var c int
		n.s.DB.QueryRowContext(n.ctx, "SELECT count FROM batches WHERE batch_id = ?", batch).Scan(&c)
		return "Batch of " + strconv.Itoa(c) + " jobs", "/batches/" + batch, ""
	}
	return "Single job", "", ""
}

// jobWhy is the reason line under a job's state.
func jobWhy(j *jobRow, approvals int, exit sql.NullInt64, refusal, cancelBy string, held bool) string {
	switch j.State {
	case "awaiting_approval":
		w := fmt.Sprintf("%d approvals so far", approvals)
		if approvals == 1 {
			w = "1 approval so far"
		}
		if held {
			w += "; held until the job before it finishes"
		}
		return w
	case "ready":
		if held {
			return "Held until the job before it finishes"
		}
		return "The device fetches it at its next check-in"
	case "delivered", "queued":
		return "The device has it"
	case "cancel_pending":
		return "Cancel sent, waiting for the device"
	case "failed":
		if exit.Valid {
			return fmt.Sprintf("Exit code %d", exit.Int64)
		}
	case "refused":
		return refusalText(refusal)
	case "cancelled":
		if cancelBy != "" {
			return "By " + cancelBy
		}
	case "expired":
		return "Not started before its deadline"
	case "lost":
		return "No result came back"
	}
	return ""
}

// likeEscape escapes the LIKE wildcards of a search word.
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
