// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/signer"
	"mmp/common/version"
	"mmp/server/internal/confirm"
	"mmp/server/internal/signjournal"
	"mmp/server/internal/signreq"
)

// A signing request (package signreq, the GUI builder, decided 1 Dec 2026) is one file with the drafts of a round
// in signing order. mmp-sign treats every draft in it exactly as a draft file: the same check, the same review,
// the same journal entry. What the request adds is the order and one run: each draft has its own "Type yes"
// (decided 1 Dec: the task and the catalog are separate decisions), and a CATALOG draft that lists an object signed
// a moment ago gets that object's envelope into its context, so its review shows what it activates.
//
// A no, or a key that doesn't count, skips that object and the run goes on; a catalog whose new item wasn't
// completed in this run isn't offered. The signatures collected are saved back into the request file after every
// object (for the next signer of an M-of-N rule), and the envelopes that have all their signatures go into the
// signed file next to it. If nothing was signed and nothing is complete, the exit code is confirm.ExitDeclined.

func parseRequest(cfg Config, raw []byte) (*signreq.Request, []*draft.Draft) {
	req, err := signreq.Parse(raw)
	if err != nil {
		die(err)
	}
	if cfg.InstallationID != "" && req.InstallationID != cfg.InstallationID {
		die(fmt.Errorf("the request is for installation %s, this signer is configured for %s", req.InstallationID, cfg.InstallationID))
	}
	drafts, err := req.Drafts()
	if err != nil {
		die(err)
	}
	for i, d := range drafts {
		if d.Type == "REVOCATION" || d.Type == "POLICY" || d.Type == "BASELINE" {
			die(fmt.Errorf("object %d of the request is a %s: a signing request carries tasks, configuration items and catalogs only; sign a %s as a draft file", i+1, d.Type, d.Type))
		}
	}
	fmt.Printf("=== signing request %s: %d object(s), each reviewed and signed on its own ===\n", req.RequestID, len(drafts))
	fmt.Printf("named by the server (not signed, not verified): %q\n", req.Title)
	return req, drafts
}

func objectWord(typ string) string {
	switch typ {
	case "TASK":
		return "the task"
	case "CATALOG":
		return "the catalog"
	case "CONFIG_ITEM":
		return "the configuration item"
	}
	return "this " + typ
}

// attach prepares a CATALOG draft; it reports whether the object can be checked and signed now.
func attach(d *draft.Draft, earlier []signreq.Earlier) bool {
	if d.Type != "CATALOG" {
		return true
	}
	missing, err := signreq.Attach(d, earlier)
	if err != nil {
		die(err)
	}
	if len(missing) > 0 {
		fmt.Printf("not offered: this catalog lists %s, an object of this request that doesn't have all its signatures.\n"+
			"A catalog is signed after the item it activates.\n", strings.Join(missing, ", "))
		return false
	}
	return true
}

func reviewRequest(cfg Config, raw []byte) {
	_, drafts := parseRequest(cfg, raw)
	for i, d := range drafts {
		fmt.Printf("\n--- object %d of %d: %s ---\n", i+1, len(drafts), d.Type)
		if d.Type == "CATALOG" {
			// A review signs nothing, so the new item's envelope doesn't exist yet: the check says so in a warning.
			fmt.Println("(until the objects before it are signed, this review can't show the items it adds from this request)")
		}
		c, err := draft.Check(d, cfg.InstallationID, cfg.TrustRootKeyIDs)
		if err != nil {
			die(fmt.Errorf("object %d: %w", i+1, err))
		}
		fmt.Print(draft.Review(c))
	}
}

func signRequest(home string, cfg Config, path string, raw []byte, keys []string, out string, yes, restore, ksMissing bool) {
	req, drafts := parseRequest(cfg, raw)
	in := bufio.NewReader(os.Stdin) // one reader for every prompt (confirm.Ask wraps it without a second buffer)
	var signers []signer.Signer
	var j *signjournal.Journal
	confirmed := ""
	var earlier []signreq.Earlier
	sf := &signreq.Signed{Format: signreq.FormatSigned, RequestID: req.RequestID, InstallationID: req.InstallationID}
	signedNow := 0
	for i, d := range drafts {
		fmt.Printf("\n--- object %d of %d: %s ---\n", i+1, len(drafts), d.Type)
		dg, err := d.Digest()
		if err != nil {
			die(fmt.Errorf("object %d: %w", i+1, err))
		}
		skip := func() { earlier = append(earlier, signreq.Earlier{Digest: dg}) }
		if !attach(d, earlier) {
			skip()
			continue
		}
		c, err := draft.Check(d, cfg.InstallationID, cfg.TrustRootKeyIDs)
		if err != nil {
			die(fmt.Errorf("object %d: %w", i+1, err))
		}
		if c.Draft.Ver < envelope.CurrentVer {
			die(fmt.Errorf("refused: object %d is envelope ver %d; mmp-sign %s signs only ver %d (N362)", i+1, c.Draft.Ver, version.Product, envelope.CurrentVer))
		}
		done := func() {
			env, err := c.Draft.EnvelopeJSON()
			if err != nil {
				die(err)
			}
			sf.Envelopes = append(sf.Envelopes, env)
			earlier = append(earlier, signreq.Earlier{Digest: dg, Envelope: env})
		}
		if c.Complete() {
			fmt.Printf("%s has all its signatures already (%s); nothing to sign\n", objectWord(d.Type), c.Rule.Status(c.Valid))
			done()
			continue
		}
		if signers == nil {
			// The first object that needs a signature decides whether the keys fit; then the journal, once.
			signers = openSigners(keys, c)
			j = journalOf(home, cfg, req.InstallationID)
			fmt.Fprintf(os.Stderr, "journal head copy in the %s: %s\n", j.Keystore.Name(), j.State())
			confirmed = verifyJournal(j, restore, ksMissing)
		}
		var use []signer.Signer
		for _, s := range signers {
			switch {
			case !c.Rule.Counts(s.KeyID()):
				fmt.Printf("key %s doesn't count for %s under the draft's policy\n", s.KeyID(), objectWord(d.Type))
			case contains(c.Valid, s.KeyID()):
				fmt.Printf("key %s has signed %s already\n", s.KeyID(), objectWord(d.Type))
			default:
				use = append(use, s)
			}
		}
		if len(use) == 0 {
			fmt.Printf("not signed: none of your keys can add a signature to %s\n", objectWord(d.Type))
			skip()
			continue
		}
		fmt.Print(draft.Review(c))
		if !yes {
			action := "sign " + objectWord(d.Type)
			if d.Type == "CATALOG" && signedNow > 0 {
				fmt.Fprintln(os.Stderr, "With no, what you signed above stays signed but is not offered to devices.")
			}
			if got, ok := confirm.Ask(in, os.Stderr, action); !ok {
				fmt.Fprintf(os.Stderr, "mmp-sign: %s was not signed: you typed %q, type yes to %s\n", objectWord(d.Type), got, action)
				skip()
				continue
			}
		}
		for _, s := range use {
			if err := c.Sign(s); err != nil {
				die(err)
			}
		}
		env, err := c.Draft.EnvelopeJSON()
		if err != nil {
			die(err)
		}
		// Journal first: nothing signed leaves this machine unjournaled (N157).
		if confirmed != "" {
			if err := j.Confirm(confirmed, time.Now().Unix()); err != nil {
				die(fmt.Errorf("journal: %w", err))
			}
			confirmed = ""
		}
		kind, ref, seq := journalRef(c)
		if err := j.Append(kind, ref, c.Digest, env, seq); err != nil {
			die(fmt.Errorf("journal: %w", err))
		}
		signedNow++
		if err := req.Set(i, c.Draft); err != nil {
			die(err)
		}
		if err := draft.WriteFileAtomic(path, req.JSON(), 0o644); err != nil {
			die(err)
		}
		fmt.Printf("signed %s with %d key(s). %s\n", objectWord(d.Type), len(use), c.Rule.Status(c.Valid))
		if c.Complete() {
			done()
		} else {
			fmt.Printf("%s needs more signatures: pass the request file to the next signer\n", objectWord(d.Type))
			skip()
		}
	}
	fmt.Println()
	if len(sf.Envelopes) == 0 {
		if signedNow == 0 {
			fmt.Fprintln(os.Stderr, "mmp-sign: nothing was signed")
			os.Exit(confirm.ExitDeclined)
		}
		fmt.Printf("signed %d object(s); none has all its signatures yet, so there is no signed file to hand back.\nrequest file updated: %s\n", signedNow, path)
		return
	}
	if out == "" {
		out = strings.TrimSuffix(path, signreq.ExtRequest) + signreq.ExtSigned
	}
	if out == path {
		die(errors.New("--out names the request file itself"))
	}
	if err := draft.WriteFileAtomic(out, sf.JSON(), 0o644); err != nil {
		die(err)
	}
	fmt.Printf("%d of %d object(s) ready, %d signed in this run; signed file written to %s\nhand it back on the request's page in the web GUI\n",
		len(sf.Envelopes), len(drafts), signedNow, out)
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
