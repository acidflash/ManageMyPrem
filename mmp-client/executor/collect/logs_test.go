// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package collect

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"path/filepath"
	"testing"
	"time"

	"mmp/client/executor/outbox"
	"mmp/client/executor/sign"
	"mmp/client/executor/store"
	"mmp/client/logs"
	"mmp/common/canon"
	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/schema"
)

type fakeReader struct {
	batches [][]logs.Raw
	seen    []map[string]string
}

func (f *fakeReader) Read(_ context.Context, _ *payload.LogFilters, c map[string]string, _ int) ([]logs.Raw, map[string]string, error) {
	f.seen = append(f.seen, c)
	n := len(f.seen)
	next := map[string]string{"journald": "cursor-" + string(rune('0'+n))}
	if n-1 < len(f.batches) {
		return f.batches[n-1], next, nil
	}
	return nil, next, nil
}

// logs.collect (LLD Client 8.3, 10.3, 5.6): entries the held log_filter_set selects become signed LOGBATCHes that pass
// their schema, redacted before signing, with the cursor stored in the same transaction and passed back next run;
// the outbox buffer cap drops the oldest LOGBATCHes and the next batch counts them in dropped_count.
func TestLogsCollector(t *testing.T) {
	inst := ids.NewUUIDv7()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, err := sign.LoadOrCreate(filepath.Join(dir, "executor.key"), inst)
	if err != nil {
		t.Fatal(err)
	}
	dev := ids.NewUUIDv7()
	store.SetMeta(st.DB, "device_id", dev)
	body := `{"linux":{"journald":[{"priority_max":4}]},"redact":[{"pattern":"(?i)(password)=\\S+","replace":"$1=***"}],"max_entry_bytes":4096,"daily_cap_bytes":1048576,"on_cap":"errors_only"}`
	ce, _ := envelope.New("CONFIG_ITEM", 1, inst, payload.ConfigItem{ItemID: "lab.logs", Version: "2", Kind: "log_filters", Body: json.RawMessage(body)})
	cb, _ := ce.JSON()
	co, _, _ := envelope.Open(cb, inst)
	digest := co.DigestString()
	st.DB.Exec(`INSERT INTO catalog_items (digest, kind, item_id, version, envelope, state, effective_risk, valid) VALUES (?, 'CONFIG_ITEM', 'lab.logs', '2', ?, 'active', 'change', 1)`, digest, cb)
	// SETTINGS are used only while the held BASELINE allows them for the device's classes (store.ValidSettings).
	for typ, p := range map[string]any{
		"BASELINE":      payload.Baseline{BaselineVersion: 1, CreatedAt: 1, Classes: map[string]payload.ClassBaseline{"lab": devtrust.DefaultClass()}},
		"DEVICE_RECORD": payload.DeviceRecord{DeviceID: dev, RecordVersion: 1, Classes: []string{"lab"}, OSFamily: "linux", EnrolledAt: 1},
	} {
		e, _ := envelope.New(typ, 1, inst, p)
		b, _ := e.JSON()
		st.DB.Exec(`INSERT INTO objects (type, version, digest, envelope, installed_at) VALUES (?, 1, 'd', ?, 1)`, typ, b)
	}
	settings := func(maxBytes int64) {
		se, _ := envelope.New("SETTINGS", 1, inst, payload.Settings{DeviceID: dev, SettingsVersion: 1, IssuedAt: 1, MaintenanceWindowIDs: []string{},
			Collectors: map[string]int64{"logs": 60}, ScanIntervalS: 43200, Buffer: payload.Buffer{MaxBytes: maxBytes, MaxAgeS: 86400}, LogFilterSet: digest})
		sb, _ := se.JSON()
		st.DB.Exec(`INSERT INTO objects (type, version, digest, envelope, installed_at) VALUES ('SETTINGS', 1, 'd', ?, 1)
			ON CONFLICT (type) DO UPDATE SET envelope = excluded.envelope`, sb)
	}
	settings(1 << 20)
	now := time.Now().Unix()
	fr := &fakeReader{batches: [][]logs.Raw{
		{{TS: now, Source: "journald", Native: "journald", Level: 3, Message: "login password=hunter2 failed", Fields: map[string]string{"unit": "sshd.service"}},
			{TS: now, Source: "journald", Native: "journald", Level: 4, Message: "warn", Fields: map[string]string{}}},
		{{TS: now, Source: "journald", Native: "journald", Level: 2, Message: "second run", Fields: map[string]string{}}},
	}}
	c := &Collector{Store: st, Key: key, Now: func() int64 { return time.Now().Unix() }, Log: log.New(io.Discard, "", 0), LogReader: fr}
	batches := func() []payload.LogBatch {
		got, _ := outbox.Get(st.DB, 0, 100, 0, time.Now().Unix()+1)
		var out []payload.LogBatch
		for _, it := range got.Items {
			o, code, err := envelope.Open(it.Envelope, inst)
			if code != refusal.OK {
				t.Fatal(err)
			}
			if o.Env.Type != "LOGBATCH" {
				continue
			}
			if code, path, err := schema.Validate("LOGBATCH", o.PayloadBytes); code != refusal.OK {
				t.Fatalf("LOGBATCH: %s %s %v\n%s", code, path, err, o.PayloadBytes)
			}
			var b payload.LogBatch
			canon.Decode(o.PayloadBytes, &b)
			out = append(out, b)
		}
		return out
	}
	c.CollectLogs(context.Background())
	bs := batches()
	if len(bs) != 1 || len(bs[0].Entries) != 2 || bs[0].Entries[0].Message != "login password=*** failed" || bs[0].FilterSet != digest ||
		bs[0].Entries[0].Level != "error" || bs[0].Seq != 1 || bs[0].DeviceID != dev {
		t.Fatalf("first batch %+v", bs)
	}
	var cur string
	st.DB.QueryRow("SELECT cursor FROM log_cursors WHERE source = 'journald'").Scan(&cur)
	if cur != "cursor-1" {
		t.Fatalf("cursor %q", cur)
	}
	c.CollectLogs(context.Background())
	if fr.seen[1]["journald"] != "cursor-1" {
		t.Fatalf("second read got cursors %v", fr.seen[1])
	}
	// The buffer is now tiny: both pending LOGBATCHes (3 entries) are dropped; the next batch counts them.
	settings(10)
	c.CollectLogs(context.Background())
	bs = batches()
	if len(bs) != 0 {
		t.Fatalf("over the cap, %d batches left", len(bs))
	}
	settings(1 << 20)
	c.CollectLogs(context.Background())
	bs = batches()
	if len(bs) != 1 || bs[0].DroppedCount != 3 || len(bs[0].Entries) != 0 {
		t.Fatalf("counter batch %+v", bs)
	}
	if n, _ := store.MetaInt(st.DB, "logs_dropped_total"); n != 3 {
		t.Fatalf("dropped_logs %d", n)
	}
}
