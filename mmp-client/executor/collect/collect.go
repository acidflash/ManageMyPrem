// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package collect is the executor's local health and inventory collectors (LLD Client 10.1, 8.1, 8.2), the slice-4
// minimum the rollout gate needs (LLD Server 9.2): a HEALTH sample every 5 minutes and a full INVENTORY every 6 hours,
// both right after the executor starts in a new boot (R165), and an INVENTORY after each finished wua.install so a
// "nothing to do" install of named KBs can be checked (N196). Each is signed with the executor key and put in the
// outbox with its own seq (R164, D7). Inventory deltas, request_full_inventory, collector intervals from SETTINGS,
// jitter, packages/programs/update_source sections and the outbox buffer caps of the baseline come with slice 6;
// until then at most 50 HEALTH and 1 INVENTORY wait in the outbox (older ones are dropped).
package collect

import (
	"context"
	"database/sql"
	"log"
	"strconv"
	"time"

	"mmp/client/executor/outbox"
	"mmp/client/executor/sign"
	"mmp/client/executor/store"
	"mmp/client/logs"
	"mmp/common/payload"
)

// Defaults (LLD Client 10.1).
const (
	HealthEvery    = 5 * time.Minute
	InventoryEvery = 6 * time.Hour
	maxHealth      = 50 // with the one INVENTORY, never enough to crowd RESULTs out of the agent's 300-item fetch
)

// Collector runs the collectors.
type Collector struct {
	Store    *store.Store
	Key      *sign.Key
	Now      func() int64
	Boot     func() payload.Boot
	Log      *log.Logger
	Services []string // reported in HEALTH.services; nil: SETTINGS.reboot.required_services, else the MMP services
	services []string

	inv    chan struct{}
	reload chan struct{}
	// Extra adds sections to each INVENTORY (Linux: repos with their freshness, LLD Client 7.4).
	Extra func() map[string]any
	// LogReader reads the system's logs (slice 10: logs.collect); nil: no log collector.
	LogReader logs.Reader
}

// Reload re-reads the intervals and services from the held SETTINGS (after a SETTINGS install, slice 9a).
func (c *Collector) Reload() {
	if c.reload == nil {
		return
	}
	select {
	case c.reload <- struct{}{}:
	default:
	}
}

// intervals are the health and inventory intervals and the HEALTH services: SETTINGS.collectors and
// SETTINGS.reboot.required_services when SETTINGS are held (Common 5.11), else the defaults.
func (c *Collector) logsInterval() time.Duration {
	if s, err := store.ValidSettings(c.Store.DB); err == nil && s != nil && s.Collectors["logs"] > 0 {
		return time.Duration(s.Collectors["logs"]) * time.Second
	}
	return LogsEvery
}

func (c *Collector) intervals() (time.Duration, time.Duration, []string) {
	h, i, svc := HealthEvery, InventoryEvery, c.Services
	if svc == nil {
		svc = DefaultServices
	}
	s, err := store.ValidSettings(c.Store.DB)
	if err != nil || s == nil {
		return h, i, svc
	}
	if v := s.Collectors["health"]; v > 0 {
		h = time.Duration(v) * time.Second
	}
	if v := s.Collectors["inventory"]; v > 0 {
		i = time.Duration(v) * time.Second
	}
	if s.Reboot != nil && len(s.Reboot.RequiredServices) > 0 && c.Services == nil {
		svc = s.Reboot.RequiredServices
	}
	return h, i, svc
}

// InventoryNow asks for an INVENTORY soon (after a wua.install).
func (c *Collector) InventoryNow() {
	select {
	case c.inv <- struct{}{}:
	default:
	}
}

// Run collects until ctx ends.
func (c *Collector) Run(ctx context.Context) {
	c.inv = make(chan struct{}, 1)
	c.reload = make(chan struct{}, 1)
	he, ie, svc := c.intervals()
	c.services = svc
	boot := c.Boot()
	last, _ := store.Meta(c.Store.DB, "last_boot_id")
	if last != boot.ID { // R165: a new boot, collect now
		c.inventory(ctx)
		c.health(ctx)
		store.SetMeta(c.Store.DB, "last_boot_id", boot.ID)
	}
	h := time.NewTicker(he)
	i := time.NewTicker(ie)
	le := c.logsInterval()
	l := time.NewTicker(le)
	defer h.Stop()
	defer i.Stop()
	defer l.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.reload:
			nh, ni, ns := c.intervals()
			if nh != he {
				he = nh
				h.Reset(he)
			}
			if ni != ie {
				ie = ni
				i.Reset(ie)
			}
			c.services = ns
			if nl := c.logsInterval(); nl != le {
				le = nl
				l.Reset(le)
			}
			c.Log.Printf("collectors: health every %s, inventory every %s, logs every %s (SETTINGS)", he, ie, le)
		case <-h.C:
			c.health(ctx)
		case <-l.C:
			c.CollectLogs(ctx)
		case <-i.C:
			c.inventory(ctx)
		case <-c.inv:
			time.Sleep(30 * time.Second) // let the OS settle its update history
			c.inventory(ctx)
		}
	}
}

func (c *Collector) deviceID(q store.Q) string { v, _ := store.Meta(q, "device_id"); return v }

func (c *Collector) health(ctx context.Context) {
	svc := c.services
	if svc == nil {
		svc = DefaultServices
	}
	s := healthSample(svc)
	err := c.Store.Tx(ctx, func(tx *sql.Tx) error {
		dev := c.deviceID(tx)
		if dev == "" {
			return nil // not enrolled yet
		}
		seq, err := store.NextSeq(tx, "seq_health")
		if err != nil {
			return err
		}
		s.DeviceID, s.Seq, s.CollectedAt, s.Boot = dev, seq, c.Now(), c.Boot()
		s.UptimeS = max(0, s.CollectedAt-s.Boot.Time)
		env, err := c.Key.Sign("HEALTH", s)
		if err != nil {
			return err
		}
		if err := outbox.Add(tx, "HEALTH", []string{strconv.FormatInt(seq, 10)}, env, c.Now()); err != nil {
			return err
		}
		// Keep the newest maxHealth pending samples (the gate only uses the newest).
		_, err = tx.Exec(`DELETE FROM outbox WHERE type = 'HEALTH' AND state = 'pending' AND seq NOT IN
			(SELECT seq FROM outbox WHERE type = 'HEALTH' AND state = 'pending' ORDER BY seq DESC LIMIT ?)`, maxHealth)
		return err
	})
	if err != nil && c.Log != nil {
		c.Log.Printf("health collector: %v", err)
	}
}

func (c *Collector) inventory(ctx context.Context) {
	sections := inventorySections(c.Log)
	if c.Extra != nil {
		for k, v := range c.Extra() {
			sections[k] = v
		}
	}
	err := c.Store.Tx(ctx, func(tx *sql.Tx) error {
		dev := c.deviceID(tx)
		if dev == "" {
			return nil
		}
		seq, err := store.NextSeq(tx, "seq_inventory")
		if err != nil {
			return err
		}
		inv := payload.Inventory{DeviceID: dev, Seq: seq, Kind: "full", CollectedAt: c.Now(), Boot: c.Boot(), Sections: sections}
		env, err := c.Key.Sign("INVENTORY", inv)
		if err != nil {
			return err
		}
		// A full snapshot replaces any pending one.
		if _, err := tx.Exec("DELETE FROM outbox WHERE type = 'INVENTORY' AND state = 'pending'"); err != nil {
			return err
		}
		return outbox.Add(tx, "INVENTORY", []string{strconv.FormatInt(seq, 10)}, env, c.Now())
	})
	if err != nil && c.Log != nil {
		c.Log.Printf("inventory collector: %v", err)
	}
}
