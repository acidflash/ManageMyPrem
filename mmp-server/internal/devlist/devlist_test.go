// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package devlist_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/server/internal/devlist"
	"mmp/server/internal/enroll"
	"mmp/server/internal/fixture"
)

func TestListAndShow(t *testing.T) {
	f := fixture.New(t) // one active device, hostname "test"
	ctx := context.Background()
	svc := &enroll.Service{DB: f.DB, InstallationID: f.Installation}
	enroll := func(host, osf string) string { // an approved enrollment: a pending device waiting for its record
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		tok, _, _ := svc.CreateToken(ctx, "t", 0, []string{"lab"}, "")
		_, csr := fixture.NewCSR(t)
		er, err := svc.Enroll(ctx, proto.EnrollRequest{Token: tok, CSRPEM: csr, OSFamily: osf, Hostname: host,
			ExecutorKey:   payload.ExecutorKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub)},
			ExecutorProof: fixture.EnrollProof(t, f.Installation, priv, csr, tok)}, "10.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		ap, err := svc.Approve(ctx, er.EnrollmentID, nil, "t")
		if err != nil {
			t.Fatal(err)
		}
		return ap.DeviceID
	}
	w11 := enroll("HOST-W11", "windows")
	a := enroll("aaa", "debian")
	f.DB.Exec("UPDATE devices SET last_seen_at = '2026-11-22 10:00:00' WHERE device_id = ?", f.DeviceID)

	all, err := devlist.List(ctx, f.DB, "")
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, d := range all {
		hosts = append(hosts, d.Hostname+"/"+d.State)
	}
	if got := strings.Join(hosts, " "); got != "aaa/pending HOST-W11/pending test/active" {
		t.Fatalf("order: %s", got)
	}
	pending, _ := devlist.List(ctx, f.DB, "pending")
	if len(pending) != 2 || pending[0].DeviceID != a || pending[1].DeviceID != w11 || pending[1].OSFamily != "windows" ||
		pending[1].RecordVersion != 0 || pending[1].LastSeen != nil {
		t.Fatalf("pending: %+v", pending)
	}
	active, _ := devlist.List(ctx, f.DB, "active")
	if len(active) != 1 || active[0].LastSeen == nil || *active[0].LastSeen < 1795200000 || active[0].RecordVersion != 1 ||
		strings.Join(active[0].Classes, ",") != "lab" {
		t.Fatalf("active: %+v", active)
	}
	if none, _ := devlist.List(ctx, f.DB, "retired"); len(none) != 0 {
		t.Fatal(none)
	}
	if _, err := devlist.List(ctx, f.DB, "gone"); err == nil {
		t.Fatal("unknown state accepted")
	}

	var tab bytes.Buffer
	devlist.Table(&tab, all)
	lines := strings.Split(strings.TrimSpace(tab.String()), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "HOSTNAME") || !strings.Contains(lines[3], "2026-11-2") ||
		!strings.Contains(lines[1], "never") || strings.Index(lines[1], a) != strings.Index(lines[0], "DEVICE ID") {
		t.Fatalf("table:\n%s", tab.String())
	}
	b, _ := json.Marshal(all)
	if !strings.Contains(string(b), `"hostname":"HOST-W11"`) || !strings.Contains(string(b), `"executor_alg":"ed25519"`) {
		t.Fatal(string(b))
	}

	d, err := devlist.Show(ctx, f.DB, f.DeviceID)
	if err != nil || len(d.Certs) != 1 || d.Certs[0].Source != "enroll" || d.Certs[0].Serial == "" || d.Certs[0].NotAfter <= d.Certs[0].IssuedAt {
		t.Fatalf("show: %v %+v", err, d)
	}
	var det bytes.Buffer
	devlist.Detail(&det, d)
	if !strings.Contains(det.String(), "certificates:") || !strings.Contains(det.String(), d.Certs[0].Serial) {
		t.Fatal(det.String())
	}
	if _, err := devlist.Show(ctx, f.DB, "01928f3e-0000-7000-8000-0000000000ee"); err != devlist.ErrNotFound {
		t.Fatal(err)
	}
}
