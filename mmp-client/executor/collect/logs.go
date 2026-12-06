// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package collect

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"mmp/client/executor/outbox"
	"mmp/client/executor/store"
	"mmp/client/logs"
	"mmp/common/payload"
	"mmp/common/schema"
)

// LogsEvery is the logs collector's default interval (LLD Client 10.1).
const LogsEvery = 60 * time.Second

const (
	logsReadMax     = 5000    // entries read per run
	logsBatchMax    = 2000    // entries per LOGBATCH
	logsBatchBytes  = 2 << 20 // entry bytes per LOGBATCH: base64 in a 4 MiB envelope (Common 13)
	logsDefaultBuf  = 100 << 20
	logsDefaultDays = 7 * 86400
)

// filters returns the held SETTINGS' log_filter_set digest and its body (Common 5.11): nil when there is none.
func filters(q store.Q) (string, *payload.LogFilters, *payload.Settings) {
	s, err := store.ValidSettings(q)
	if err != nil || s == nil || s.LogFilterSet == "" {
		return "", nil, s
	}
	ds, items, err := store.ActiveConfig(q, "log_filters")
	if err != nil {
		return "", nil, s
	}
	for i, d := range ds {
		if d == s.LogFilterSet {
			var f payload.LogFilters
			if json.Unmarshal(items[i].Body, &f) == nil {
				return d, &f, s
			}
		}
	}
	return "", nil, s
}

// CollectLogs runs logs.collect once (the collector's loop; tests and the e2e harness call it directly): read after the cursors, filter, redact and cap, sign LOGBATCHes into the outbox and
// store the new cursors and the day's usage in the same transaction; then apply the outbox buffer cap to LOGBATCHes
// (oldest first; their entries are counted in the next batch's dropped_count and STATUS.outbox.dropped_logs).
func (c *Collector) CollectLogs(ctx context.Context) {
	if c.LogReader == nil {
		return
	}
	digest, f, s := filters(c.Store.DB)
	if f == nil {
		return
	}
	p, err := logs.New(f)
	if err != nil {
		c.Log.Printf("logs collector: %v", err)
		return
	}
	cursors := map[string]string{}
	if rows, err := c.Store.DB.Query("SELECT source, cursor FROM log_cursors"); err == nil {
		for rows.Next() {
			var k, v string
			rows.Scan(&k, &v)
			cursors[k] = v
		}
		rows.Close()
	}
	raws, next, err := c.LogReader.Read(ctx, f, cursors, logsReadMax)
	if err != nil {
		if !errors.Is(err, logs.ErrCursorReset) {
			c.Log.Printf("logs collector: %v", err)
			return
		}
		c.Log.Printf("logs collector: %v (entries in between are not collected)", err)
	}
	var u logs.Usage
	if v, _ := store.Meta(c.Store.DB, "logs_usage"); v != "" {
		json.Unmarshal([]byte(v), &u)
	}
	entries := p.Process(raws, &u, time.Unix(c.Now(), 0), schema.LogLevel)
	err = c.Store.Tx(ctx, func(tx *sql.Tx) error {
		dev := c.deviceID(tx)
		if dev == "" {
			return nil
		}
		outDropped, _ := store.MetaInt(tx, "logs_outbox_dropped")
		batches := logs.Batches(entries, logsBatchMax, logsBatchBytes)
		if len(batches) == 0 && (u.DroppedAt > 0 || outDropped > 0) {
			batches = [][]payload.LogEntry{{}} // the counters travel even without entries
		}
		for i, es := range batches {
			seq, err := store.NextSeq(tx, "seq_logbatch")
			if err != nil {
				return err
			}
			b := payload.LogBatch{DeviceID: dev, Seq: seq, FilterSet: digest, Entries: es}
			if b.Entries == nil {
				b.Entries = []payload.LogEntry{}
			}
			if i == 0 {
				b.DroppedCount, b.Dropped = outDropped, u.DroppedAt
			}
			env, err := c.Key.Sign("LOGBATCH", b)
			if err != nil {
				return err
			}
			if err := outbox.Add(tx, "LOGBATCH", []string{strconv.FormatInt(seq, 10), strconv.Itoa(len(es))}, env, c.Now()); err != nil {
				return err
			}
		}
		if len(batches) > 0 {
			u.DroppedAt = 0
			if err := store.SetMeta(tx, "logs_outbox_dropped", "0"); err != nil {
				return err
			}
		}
		for k, v := range next {
			if _, err := tx.Exec("INSERT INTO log_cursors (source, cursor) VALUES (?, ?) ON CONFLICT (source) DO UPDATE SET cursor = excluded.cursor", k, v); err != nil {
				return err
			}
		}
		ub, _ := json.Marshal(u)
		if err := store.SetMeta(tx, "logs_usage", string(ub)); err != nil {
			return err
		}
		return c.capLogs(tx, s)
	})
	if err != nil {
		c.Log.Printf("logs collector: %v", err)
	}
}

// capLogs drops the oldest pending LOGBATCHes while the outbox is over SETTINGS.buffer.max_bytes, and those older
// than max_age_s (LLD Client 5.6). RESULTs are never dropped; other types aren't touched here.
func (c *Collector) capLogs(tx *sql.Tx, s *payload.Settings) error {
	maxBytes, maxAge := int64(logsDefaultBuf), int64(logsDefaultDays)
	if s != nil && s.Buffer.MaxBytes > 0 {
		maxBytes, maxAge = s.Buffer.MaxBytes, s.Buffer.MaxAgeS
	}
	var total int64
	if err := tx.QueryRow("SELECT COALESCE(SUM(bytes), 0) FROM outbox WHERE state = 'pending'").Scan(&total); err != nil {
		return err
	}
	rows, err := tx.Query("SELECT seq, ref, bytes, created_at FROM outbox WHERE type = 'LOGBATCH' AND state = 'pending' ORDER BY seq")
	if err != nil {
		return err
	}
	type it struct {
		seq, bytes, created int64
		n                   int64
	}
	var drop []it
	now := c.Now()
	for rows.Next() {
		var x it
		var ref string
		if err := rows.Scan(&x.seq, &ref, &x.bytes, &x.created); err != nil {
			rows.Close()
			return err
		}
		if total <= maxBytes && (maxAge <= 0 || x.created >= now-maxAge) {
			continue
		}
		if _, n, ok := strings.Cut(ref, "/"); ok {
			x.n, _ = strconv.ParseInt(n, 10, 64)
		}
		drop = append(drop, x)
		total -= x.bytes
	}
	rows.Close()
	var n int64
	for _, x := range drop {
		if _, err := tx.Exec("DELETE FROM outbox WHERE seq = ?", x.seq); err != nil {
			return err
		}
		n += x.n
	}
	if n == 0 {
		return nil
	}
	for _, k := range []string{"logs_outbox_dropped", "logs_dropped_total"} {
		v, _ := store.MetaInt(tx, k)
		if err := store.SetMeta(tx, k, strconv.FormatInt(v+n, 10)); err != nil {
			return err
		}
	}
	return nil
}
