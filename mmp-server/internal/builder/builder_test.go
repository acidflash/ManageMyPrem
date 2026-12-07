// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package builder_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/builder"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
	"mmp/server/internal/keyfile"
	"mmp/server/internal/replace"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/signreq"
)

const listScript = "$p = $MMP.params.path\nGet-ChildItem -LiteralPath $p | ForEach-Object { $_.Name }\n"

// listForm is the task form filled in for the example of 1 Dec: list a folder on Windows.
func listForm(version string) url.Values {
	return url.Values{"name": {"List a folder (Windows)"}, "task_id": {"lab.win.listdir"}, "version": {version},
		"description": {"Read-only: lists the entries of a folder"}, "os_windows": {"on"}, "osv_windows": {"10.0.14393"},
		"interpreter": {"powershell"}, "body": {strings.ReplaceAll(listScript, "\n", "\r\n")}, "risk": {"read-only"}, "run_as": {"unprivileged"},
		"network": {"none"}, "reboot": {"never"}, "timeout_s": {"120"}, "output": {"json"}, "idempotent": {"on"}, "add_to_catalog": {"on"},
		"prows": {"1"}, "p0_name": {"path"}, "p0_kind": {builder.KindWinPath}, "p0_default": {`C:\`}, "p0_maxlen": {"200"}}
}

type rig struct {
	t   *testing.T
	f   *fixture.Fixture
	s   *builder.Service
	ctx context.Context
	bin string // mmp-sign
	dir string
	key string // the catalog key as a key file
}

var signBin string // built once per test binary

func newRig(t *testing.T) *rig {
	f := fixture.New(t)
	r := &rig{t: t, f: f, ctx: context.Background(), dir: t.TempDir()}
	r.s = &builder.Service{DB: f.DB, InstallationID: f.Installation, TrustRoots: []string{f.Keys.RootKeyID()}, Now: time.Now,
		Replace: &replace.Applier{DB: f.DB, Canceller: &jobs.Canceller{DB: f.DB, Signer: f.JobKey, InstallationID: f.Installation, Now: time.Now},
			Engine: &scheduler.Engine{DB: f.DB, Creator: f.Creator, Now: time.Now}}}
	// The fixture's device reports no client version; the import guard for envelope ver 2 (N362) wants 0.14 or later.
	if _, err := f.DB.Exec("UPDATE devices SET client_version = '0.15.0'"); err != nil {
		t.Fatal(err)
	}
	return r
}

// signer sets up an mmp-sign home (key store: the lab fallback file) and the fixture's catalog key as a key file.
func (r *rig) signer() {
	t := r.t
	if signBin == "" {
		dir, err := os.MkdirTemp("", "mmp-sign-test")
		if err != nil {
			t.Fatal(err)
		}
		signBin = filepath.Join(dir, "mmp-sign")
		if out, err := exec.Command("go", "build", "-o", signBin, "mmp/server/cmd/mmp-sign").CombinedOutput(); err != nil {
			t.Fatalf("build mmp-sign: %v\n%s", err, out)
		}
	}
	r.bin = signBin
	kf, err := keyfile.Seal(r.f.Keys.CatalogKey(), []byte("correct horse battery"), "test catalog", keyfile.Params{T: 1, MKiB: 8 << 10, P: 1})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(kf)
	r.key = filepath.Join(r.dir, "catalog.key")
	if err := os.WriteFile(r.key, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := r.run("", "init", "--installation", r.f.Installation, "--trust-root-key-id", r.f.Keys.RootKeyID(), "--keystore", "file"); err != nil {
		t.Fatalf("mmp-sign init: %v\n%s", err, out)
	}
}

func (r *rig) run(stdin string, args ...string) (string, error) {
	c := exec.Command(r.bin, args...)
	c.Env = append(os.Environ(), "MMP_SIGN_HOME="+filepath.Join(r.dir, "home"), "MMP_SIGN_PASSPHRASE=correct horse battery")
	c.Stdin = strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	return string(out), err
}

// draft creates a task draft from the form and returns its ID.
func (r *rig) draft(v url.Values) string {
	r.t.Helper()
	id, err := r.s.NewTask(r.ctx, "user:test", "")
	if err != nil {
		r.t.Fatal(err)
	}
	f := builder.ParseForm(v, builder.EmptyTask())
	if len(f.Problems) > 0 {
		r.t.Fatalf("form problems: %v", f.Problems)
	}
	if err := r.s.SaveTask(r.ctx, id, "user:test", f.Task, f.AddToCatalog); err != nil {
		r.t.Fatal(err)
	}
	return id
}

// sign writes the request file, runs mmp-sign sign on it with the answers and returns its output and the signed
// file's content (nil if none was written).
func (r *rig) sign(id, answers string) (string, []byte, error) {
	r.t.Helper()
	d, err := r.s.Get(r.ctx, id)
	if err != nil {
		r.t.Fatal(err)
	}
	req := filepath.Join(r.dir, id+signreq.ExtRequest)
	if _, err := os.Stat(req); err != nil { // a second run continues with the file the first one updated
		if err := os.WriteFile(req, d.Request, 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
	out, runErr := r.run(answers, "sign", "--key", "file:"+r.key, req)
	signed, _ := os.ReadFile(filepath.Join(r.dir, id+signreq.ExtSigned))
	return out, signed, runErr
}

func (r *rig) active(digest string) bool {
	var n int
	r.f.DB.QueryRow("SELECT COUNT(*) FROM catalog_active WHERE digest = ? AND generation = (SELECT MAX(generation) FROM catalog_active)", digest).Scan(&n)
	return n > 0
}

func (r *rig) imported(digest string) bool {
	var n int
	r.f.DB.QueryRow("SELECT COUNT(*) FROM catalog_items WHERE digest = ?", digest).Scan(&n)
	return n > 0
}

// The whole round with the real mmp-sign: form -> draft -> request -> two reviews and two "yes" -> signed file ->
// import; then a new version that replaces the old one, a declined catalog, and the catalog-only request.
func TestBuilderRound(t *testing.T) {
	r := newRig(t)
	r.signer()

	// The form: a PowerShell task with a Windows path parameter.
	id := r.draft(listForm("1.0.0"))
	d, _ := r.s.Get(r.ctx, id)
	if d.Task.Body != listScript {
		t.Fatalf("the script keeps CR LF or lost its end: %q", d.Task.Body)
	}
	if p := d.Task.Params["path"]; p.Pattern == nil || *p.Pattern != builder.WinPathPattern || p.Default != `C:\` {
		t.Fatalf("path parameter: %+v", p)
	}
	rep, err := r.s.Check(r.ctx, d)
	if err != nil || !rep.OK() {
		t.Fatalf("check: %v %+v", err, rep)
	}
	if rep.Effective != "read-only" || rep.Needed != 1 || len(rep.Replaces) != 0 || rep.NextGen != 2 {
		t.Fatalf("report: %+v", rep)
	}
	if err := r.s.Request(r.ctx, id, "user:test", nil); err != nil {
		t.Fatal(err)
	}
	d, _ = r.s.Get(r.ctx, id)
	if d.State != builder.StateRequested || d.ObjectDigest != rep.Digest || d.CatalogDigest == "" || d.BaseGeneration != 1 {
		t.Fatalf("after request: %+v", d)
	}
	if err := r.s.SaveTask(r.ctx, id, "user:test", d.Task, true); err == nil {
		t.Fatal("a requested draft could still be edited")
	}

	// mmp-sign review shows both objects without signing.
	req := filepath.Join(r.dir, id+signreq.ExtRequest)
	os.WriteFile(req, d.Request, 0o644)
	out, err := r.run("", "review", req)
	if err != nil || !strings.Contains(out, "object 1 of 2: TASK") || !strings.Contains(out, "object 2 of 2: CATALOG") || !strings.Contains(out, "Get-ChildItem") {
		t.Fatalf("review: %v\n%s", err, out)
	}

	// A no to the task: nothing signed, exit 3, no signed file.
	out, signed, err := r.sign(id, "no\n")
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 3 || signed != nil || !strings.Contains(out, "not offered") {
		t.Fatalf("declined task: err %v, signed %d bytes\n%s", err, len(signed), out)
	}

	// yes, yes.
	out, signed, err = r.sign(id, "yes\nyes\n")
	if err != nil || signed == nil {
		t.Fatalf("sign: %v\n%s", err, out)
	}
	for _, want := range []string{"Type yes to sign the task:", "Type yes to sign the catalog:", "lab.win.listdir", "2 of 2 object(s) ready"} {
		if !strings.Contains(out, want) {
			t.Fatalf("mmp-sign output lacks %q:\n%s", want, out)
		}
	}

	// Uploads that must change nothing: another request's ID, the request file itself, a foreign object.
	sf, err := signreq.ParseSigned(signed)
	if err != nil || len(sf.Envelopes) != 2 {
		t.Fatalf("signed file: %v", err)
	}
	other := *sf
	other.RequestID = "01900000-0000-7000-8000-000000000000"
	foreign := *sf
	foreignEnv, _, _ := r.f.Keys.Task(fixture.Script("lab.foreign", "true\n", "text"))
	foreign.Envelopes = []json.RawMessage{sf.Envelopes[0], foreignEnv}
	onlyCat := *sf
	onlyCat.Envelopes = sf.Envelopes[1:]
	for name, b := range map[string][]byte{"other request": other.JSON(), "request file": d.Request, "foreign object": foreign.JSON(),
		"catalog without task": onlyCat.JSON(), "junk": []byte("{")} {
		var rf *builder.Refused
		if _, err := r.s.Upload(r.ctx, id, "user:test", b); !errors.As(err, &rf) {
			t.Fatalf("%s: upload not refused: %v", name, err)
		}
		if r.imported(d.ObjectDigest) {
			t.Fatalf("%s: the task was imported", name)
		}
	}

	// The real one.
	msg, err := r.s.Upload(r.ctx, id, "user:test", signed)
	if err != nil || !strings.Contains(msg, "Imported TASK") || !strings.Contains(msg, "Imported CATALOG 2") {
		t.Fatalf("upload: %v %q", err, msg)
	}
	if !r.active(d.ObjectDigest) {
		t.Fatal("the task is not active in the newest catalog")
	}
	if !r.active(r.f.Tasks["lab.uptime"]) {
		t.Fatal("the catalog lost a task it had")
	}
	if _, err := r.s.Upload(r.ctx, id, "user:test", signed); err == nil {
		t.Fatal("the same signed file imported twice")
	}
	v1 := d.ObjectDigest

	// The same version again is refused by the check; version 1.0.1 replaces 1.0.0.
	id = r.draft(listForm("1.0.0"))
	d, _ = r.s.Get(r.ctx, id)
	if rep, _ := r.s.Check(r.ctx, d); rep.OK() {
		t.Fatal("an imported version passed the check")
	}
	if _, err := r.f.DB.Exec(`INSERT INTO schedules (schedule_id, name, task_digest, params, rule, rrule, tz, validity_s, created_by, created_at)
		VALUES ('01900000-0000-7000-8000-000000000001', 'nightly-list', ?, '{}', '{}', 'FREQ=DAILY', 'UTC', 3600, 'test', UTC_TIMESTAMP(6))`, v1); err != nil {
		t.Fatal(err)
	}
	id2, err := r.s.NewTask(r.ctx, "user:test", v1) // "New version from this"
	if err != nil {
		t.Fatal(err)
	}
	d, _ = r.s.Get(r.ctx, id2)
	if d.Version != "1.0.1" || d.Task.Body != listScript || d.Task.Params["path"].Default != `C:\` {
		t.Fatalf("copy: %+v", d.Task)
	}
	rep, _ = r.s.Check(r.ctx, d)
	if !rep.OK() || len(rep.Replaces) != 1 || rep.Replaces[0].Digest != v1 || len(rep.Replaces[0].Schedules) != 1 || rep.NextGen != 3 {
		t.Fatalf("replace report: %+v", rep)
	}
	if err := r.s.Request(r.ctx, id2, "user:test", nil); err != nil {
		t.Fatal(err)
	}
	d, _ = r.s.Get(r.ctx, id2)

	// yes to the task, no to the catalog: the task is imported but not active, and 1.0.0 stays active.
	out, signed, err = r.sign(id2, "yes\nno\n")
	if err != nil || signed == nil || !strings.Contains(out, "1 of 2 object(s) ready") || !strings.Contains(out, "stays signed but is not offered") {
		t.Fatalf("task only: %v\n%s", err, out)
	}
	msg, err = r.s.Upload(r.ctx, id2, "user:test", signed)
	if err != nil || !strings.Contains(msg, "not active yet") {
		t.Fatalf("upload task only: %v %q", err, msg)
	}
	v2 := d.ObjectDigest
	if !r.imported(v2) || r.active(v2) || !r.active(v1) {
		t.Fatal("after a declined catalog: want 1.0.1 imported and not active, 1.0.0 still active")
	}
	schedTask := func() (dg string) {
		r.f.DB.QueryRow("SELECT task_digest FROM schedules WHERE name = 'nightly-list'").Scan(&dg)
		return
	}
	var pending int
	r.f.DB.QueryRow("SELECT COUNT(*) FROM task_replacements").Scan(&pending)
	if schedTask() != v1 || pending != 0 {
		t.Fatal("a declined catalog moved a schedule or recorded a replacement (N385)")
	}

	// "Add to the catalog" for 1.0.1: a catalog-only request; it takes 1.0.0 out.
	id3, err := r.s.RequestCatalog(r.ctx, "user:test", v2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.RequestCatalog(r.ctx, "user:test", v2); err == nil {
		t.Fatal("a second open catalog request for the same task")
	}
	out, signed, err = r.sign(id3, "yes\n")
	if err != nil || signed == nil {
		t.Fatalf("catalog only: %v\n%s", err, out)
	}
	if d3, _ := r.s.Get(r.ctx, id3); len(d3.Moves) != 1 || !d3.Moves[0].Move || d3.Moves[0].Name != "nightly-list" || d3.Moves[0].From != v1 {
		t.Fatalf("the catalog-only request's schedule choices: %+v", d3.Moves)
	}
	if msg, err = r.s.Upload(r.ctx, id3, "user:test", signed); err != nil || !strings.Contains(msg, "Imported CATALOG 3") ||
		!strings.Contains(msg, "Moved to the new version: nightly-list") {
		t.Fatalf("upload catalog only: %v %q", err, msg)
	}
	if schedTask() != v2 {
		t.Fatal("the schedule didn't move to 1.0.1 (N385)")
	}
	if !r.active(v2) || r.active(v1) || !r.active(r.f.Tasks["lab.uptime"]) {
		t.Fatal("after the catalog-only request: want 1.0.1 active, 1.0.0 not, lab.uptime still active")
	}
	if _, err := r.s.RequestCatalog(r.ctx, "user:test", v2); err == nil {
		t.Fatal("an active task could be added to the catalog again")
	}
}

// A request built on a catalog that is no longer the newest is stale; the import refuses its catalog, and the
// task alone stays imported. Reopen makes it a draft again.
func TestBuilderStaleAndReopen(t *testing.T) {
	r := newRig(t)
	r.signer()
	id := r.draft(listForm("1.0.0"))
	if err := r.s.Request(r.ctx, id, "user:test", nil); err != nil {
		t.Fatal(err)
	}
	d, _ := r.s.Get(r.ctx, id)
	_, signed, err := r.sign(id, "yes\nyes\n")
	if err != nil {
		t.Fatal(err)
	}
	// Meanwhile someone imports CATALOG 2.
	cat, _ := r.f.Keys.Catalog(2, time.Now().Unix(), []string{r.f.Tasks["lab.uptime"]})
	r.f.Import(t, cat)
	if stale, _ := r.s.Stale(r.ctx, d); !stale {
		t.Fatal("not stale after another catalog")
	}
	msg, err := r.s.Upload(r.ctx, id, "user:test", signed)
	if err != nil || !strings.Contains(msg, "NOT imported") || r.active(d.ObjectDigest) || !r.imported(d.ObjectDigest) {
		t.Fatalf("stale upload: %v %q", err, msg)
	}

	id = r.draft(listForm("2.0.0"))
	if err := r.s.Request(r.ctx, id, "user:test", nil); err != nil {
		t.Fatal(err)
	}
	if err := r.s.Discard(r.ctx, id, "user:test"); err == nil {
		t.Fatal("an open request was discarded")
	}
	if err := r.s.Reopen(r.ctx, id, "user:test"); err != nil {
		t.Fatal(err)
	}
	d, _ = r.s.Get(r.ctx, id)
	if d.State != builder.StateDraft || d.Request != nil && len(d.Request) > 0 || d.ObjectDigest != "" {
		t.Fatalf("after reopen: %+v", d)
	}
	if err := r.s.Discard(r.ctx, id, "user:test"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.Get(r.ctx, id); !errors.Is(err, builder.ErrNotFound) {
		t.Fatalf("a discarded draft is still there: %v", err)
	}
}

// What the form and the check refuse, in the form's words.
func TestBuilderCheck(t *testing.T) {
	r := newRig(t)
	problems := func(edit func(url.Values)) string {
		v := listForm("1.0.0")
		edit(v)
		f := builder.ParseForm(v, builder.EmptyTask())
		if len(f.Problems) > 0 {
			return strings.Join(f.Problems, "; ")
		}
		rep, err := r.s.Check(r.ctx, &builder.Draft{ID: "x", Kind: builder.KindTask, Task: f.Task, AddToCatalog: true})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(rep.Problems, "; ")
	}
	for name, c := range map[string]struct {
		edit func(url.Values)
		want string
	}{
		"fine":             {func(v url.Values) {}, ""},
		"no task id":       {func(v url.Values) { v.Set("task_id", "") }, "Task ID"},
		"bad version":      {func(v url.Values) { v.Set("version", "1.0") }, "Version"},
		"empty script":     {func(v url.Values) { v.Set("body", "") }, "Script"},
		"no os":            {func(v url.Values) { v.Del("os_windows") }, "PowerShell script runs on Windows"},
		"bash on windows":  {func(v url.Values) { v.Set("interpreter", "bash") }, "doesn't run on Windows"},
		"default vs rule":  {func(v url.Values) { v.Set("p0_default", "C:\\*") }, "default doesn't fit"},
		"bad pattern":      {func(v url.Values) { v.Set("p0_kind", builder.KindPattern); v.Set("p0_pattern", "(") }, "pattern isn't a valid"},
		"bad param name":   {func(v url.Values) { v.Set("p0_name", "Path") }, "Parameter name"},
		"timeout":          {func(v url.Values) { v.Set("timeout_s", "soon") }, "Stop after"},
		"read-only system": {func(v url.Values) { v.Set("run_as", "system") }, "Runs as"},
		"imported already": {func(v url.Values) {
			v.Set("task_id", "lab.uptime")
			v.Set("interpreter", "bash")
			v.Del("os_windows")
			v.Set("os_ubuntu", "on")
		}, "imported already"},
		"number range": {func(v url.Values) {
			v.Set("p0_kind", builder.KindNumber)
			v.Set("p0_default", "")
			v.Set("p0_min", "9")
			v.Set("p0_max", "1")
		}, "lowest value is above"},
		"choice default": {func(v url.Values) {
			v.Set("p0_kind", builder.KindChoice)
			v.Set("p0_choices", "C:\\\nD:\\")
			v.Set("p0_default", "E:\\")
		}, "default doesn't fit"},
	} {
		got := problems(c.edit)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: problems %q, want %q", name, got, c.want)
		}
	}

	// Every kind round-trips through a spec and back to the same row.
	v := listForm("1.0.0")
	v.Set("prows", "6")
	for i, k := range [][4]string{{"count", builder.KindNumber, "5", ""}, {"mode", builder.KindChoice, "fast", "fast\nslow"},
		{"deep", builder.KindYesNo, "yes", ""}, {"note", builder.KindText, "", ""}, {"dir", builder.KindLinuxPath, "/var/log", ""}} {
		p := "p" + string(rune('1'+i)) + "_"
		v.Set(p+"name", k[0])
		v.Set(p+"kind", k[1])
		v.Set(p+"default", k[2])
		v.Set(p+"choices", k[3])
	}
	f := builder.ParseForm(v, builder.EmptyTask())
	if len(f.Problems) > 0 || len(f.Task.Params) != 6 {
		t.Fatalf("six parameters: %v %d", f.Problems, len(f.Task.Params))
	}
	raw, _ := json.Marshal(f.Task)
	var back payload.Task
	json.Unmarshal(raw, &back)
	kinds := map[string]string{}
	for _, row := range builder.Rows(&back) {
		kinds[row.Name] = row.Kind
	}
	for name, kind := range map[string]string{"count": builder.KindNumber, "mode": builder.KindChoice, "deep": builder.KindYesNo, "note": builder.KindText,
		"dir": builder.KindLinuxPath, "path": builder.KindWinPath} {
		if kinds[name] != kind {
			t.Errorf("parameter %s comes back as %q, want %q", name, kinds[name], kind)
		}
	}
	if rep, err := r.s.Check(r.ctx, &builder.Draft{ID: "x", Kind: builder.KindTask, Task: f.Task}); err != nil || !rep.OK() {
		t.Fatalf("six parameters don't pass the check: %v %+v", err, rep)
	}
}

func TestNextVersion(t *testing.T) {
	for in, want := range map[string]string{"1.0.0": "1.0.1", "2.9.19": "2.9.20", "1.0.0-rc1": "1.0.0-rc1", "x": "x"} {
		if got := builder.NextVersion(in); got != want {
			t.Errorf("NextVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
