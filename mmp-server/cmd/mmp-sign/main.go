// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// mmp-sign is the offline signing tool (HLD 3.4, LLD Server 6.1): the only way POLICY, BASELINE, TASK, CATALOG and
// REVOCATION come into existence. It has no network code; drafts and envelopes move as files.
//
//	mmp-sign init --installation ID --trust-root-key-id ID... [--keystore os|file]
//	mmp-sign key new --out FILE [--label TEXT] [--policy-entry FILE] [--kdf-memory-mib 64] [--kdf-passes 3]
//	mmp-sign key show FILE...
//	mmp-sign review DRAFT
//	mmp-sign sign --key file:PATH [--key file:PATH]... [--out ENVELOPE] [--yes] [--confirm-restore] [--confirm-keystore-missing] DRAFT
//	mmp-sign review|sign ... REQUEST.mmpreq           (a signing request from the GUI builder: request.go)
//	mmp-sign export-history --out FILE
//	mmp-sign journal verify                         (N258: hash chain, envelopes, the key store copy of the head)
//	mmp-sign key generate --yubikey [--slot 9c] [--serial N] [--label TEXT] [--policy-entry FILE] [--replace-slot]
//	mmp-sign key show --yubikey [--slot 9c] [--serial N]
//	mmp-sign sign --key yubikey[:SLOT][@SERIAL] ... DRAFT   (N344: PIV Ed25519, PIN and touch for every signature)
//	mmp-sign key generate --openpgp [--serial HEX] [--label TEXT] [--policy-entry FILE] [--replace-key]
//	mmp-sign key show --openpgp [--serial HEX]
//	mmp-sign card status --openpgp [--serial HEX]
//	mmp-sign card pin --openpgp [--admin] [--serial HEX]
//	mmp-sign card test-sign --key yubikey[:SLOT][@SERIAL]|openpgp[@SERIAL] [--size N]...
//	mmp-sign sign --key openpgp[@SERIAL] ... DRAFT          (N359: OpenPGP card Ed25519, PIN for every signature, touch where the card has it)
//
// Every command takes --home DIR (default $MMP_SIGN_HOME, else <user config dir>/mmp-sign): config.json (the
// installation and the trust root key IDs the POLICY chain is verified from) and the journal. Without config.json
// mmp-sign signs nothing but the bootstrap POLICY of a new installation (N158).
//
// Key backends (package mmp/common/signer): file:PATH is a passphrase-protected Ed25519 key file (simple mode;
// format in mmp/server/internal/keyfile); yubikey[:SLOT][@SERIAL] is an Ed25519 key generated on a YubiKey (PIV,
// firmware 5.7+, PIN and touch policy always; package mmp/server/internal/yubikey, slice 12, N344);
// openpgp[@SERIAL] is an Ed25519 key generated on an OpenPGP card's signature slot (package
// mmp/server/internal/openpgpcard, N359). Specs are parsed by mmp/server/internal/keyspec.
//
// Every run with a configured home appends a line to <home>/mmp-sign.log with the state of the key store copy of the
// journal head (present, missing, mismatch, ahead; N258), and sign and review print it. In hardened mode M of N signers each run sign on
// the same draft file, which collects the signatures; one signer holding several key files (a lab) can pass --key
// once per file. The passphrase is read from the terminal without echo; MMP_SIGN_PASSPHRASE (one passphrase for
// every key) exists for tests and scripted lab runs only.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"mmp/common/version"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/revocation"
	"mmp/common/signer"
	"mmp/server/internal/confirm"
	"mmp/server/internal/keyfile"
	"mmp/server/internal/keyspec"
	"mmp/server/internal/signjournal"
	"mmp/server/internal/signreq"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func die(err error) {
	fmt.Fprintln(os.Stderr, "mmp-sign:", err)
	os.Exit(1)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: mmp-sign init | key new | key show | review | sign | export-history  (mmp-sign help for details)")
	os.Exit(2)
}

// Config is <home>/config.json.
type Config struct {
	InstallationID  string   `json:"installation_id"`
	TrustRootKeyIDs []string `json:"trust_root_key_ids"`
	Keystore        string   `json:"keystore"` // "os" (default) or "file" (LAB FALLBACK)
}

func defaultHome() string {
	if h := os.Getenv("MMP_SIGN_HOME"); h != "" {
		return h
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return ".mmp-sign"
	}
	return filepath.Join(d, "mmp-sign")
}

func loadConfig(home string) Config {
	var c Config
	b, err := os.ReadFile(filepath.Join(home, "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return c
	}
	if err != nil {
		die(err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		die(fmt.Errorf("config.json: %w", err))
	}
	return c
}

func (c Config) keystore(home string) signjournal.Keystore {
	if c.Keystore == "file" {
		return signjournal.File{Path: filepath.Join(home, "keystore-LAB-FALLBACK.json")}
	}
	return signjournal.OS{}
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "key" || cmd == "journal" || cmd == "card" {
		if len(args) < 1 {
			usage()
		}
		cmd, args = cmd+" "+args[0], args[1:]
	}
	if cmd != "version" && cmd != "help" {
		runLog(cmd) // N258: the key store copy's state, before the command runs (die exits without deferred calls)
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	home := fs.String("home", defaultHome(), "mmp-sign home (config.json, journal)")
	switch cmd {
	case "version":
		fmt.Println("mmp-sign", version.Product, version.SourceURL())
	case "help", "-h", "--help":
		fmt.Println(helpText)
	case "init":
		inst := fs.String("installation", "", "installation ID")
		ks := fs.String("keystore", "os", "where the journal head copy lives: os (Credential Manager, Secret Service, Keychain) or file (LAB FALLBACK)")
		var roots multi
		fs.Var(&roots, "trust-root-key-id", "trust root key ID the POLICY chain is verified from (repeat; as in the clients' trust.json)")
		fs.Parse(args)
		if *inst == "" || len(roots) == 0 {
			die(errors.New("--installation and --trust-root-key-id are required"))
		}
		if *ks != "os" && *ks != "file" {
			die(errors.New("--keystore os|file"))
		}
		if err := os.MkdirAll(*home, 0o700); err != nil {
			die(err)
		}
		b, _ := json.MarshalIndent(Config{InstallationID: *inst, TrustRootKeyIDs: roots, Keystore: *ks}, "", "  ")
		if err := draft.WriteFileAtomic(filepath.Join(*home, "config.json"), append(b, '\n'), 0o600); err != nil {
			die(err)
		}
		fmt.Printf("mmp-sign configured in %s for installation %s\n", *home, *inst)
		if *ks == "file" {
			fmt.Println("WARNING: keystore=file is the LAB FALLBACK: the journal head copy is a file in the mmp-sign home and doesn't survive what the journal doesn't")
		}
	case "key new":
		out := fs.String("out", "", "key file to create (mode 0600, never overwritten)")
		label := fs.String("label", "", "label stored in the file and used as the catalog signer name")
		entry := fs.String("policy-entry", "", "also write the POLICY key entry (key_id, pub, name) here, for mmp-admin export policy")
		mem := fs.Uint("kdf-memory-mib", 64, "Argon2id memory, MiB (at least 8)")
		passes := fs.Uint("kdf-passes", 3, "Argon2id passes")
		fs.Parse(args)
		if *out == "" {
			die(errors.New("--out required"))
		}
		pass := passphrase("new passphrase for "+*out, true)
		f, err := keyfile.Create(*out, pass, *label, keyfile.Params{T: uint32(*passes), MKiB: uint32(*mem) << 10, P: 4})
		if err != nil {
			die(err)
		}
		if *entry != "" {
			if err := os.WriteFile(*entry, policyEntry(f), 0o644); err != nil {
				die(err)
			}
		}
		show(*out, f)
	case "key generate":
		yk := fs.Bool("yubikey", false, "generate on a YubiKey (PIV Ed25519, firmware 5.7+)")
		op := fs.Bool("openpgp", false, "generate on an OpenPGP card's signature key (Ed25519; N359)")
		replaceKey := fs.Bool("replace-key", false, "openpgp: overwrite a key already in the card's signature slot (it is lost for good)")
		slot := fs.String("slot", "9c", "PIV slot (9c: digital signature)")
		serial := fs.String("serial", "", "the card's serial when several are plugged in (YubiKey PIV: decimal; OpenPGP: 8 hex digits)")
		label := fs.String("label", "", "name for the POLICY entry (e.g. \"YubiKey 1\")")
		entry := fs.String("policy-entry", "", "also write the POLICY key entry (key_id, pub, name) here")
		replace := fs.Bool("replace-slot", false, "overwrite a key already in the slot (it is lost for good)")
		mkMode := fs.String("management-key", "prompt", "prompt (type the PIV management key, hex) or pin-protected (the YubiKey keeps it behind the PIN)")
		fs.Parse(args)
		switch {
		case *yk && *op:
			die(errors.New("key generate: --yubikey or --openpgp, not both"))
		case *op:
			opGenerate(opSerial(*serial), *label, *entry, *replaceKey)
		case *yk:
			ykGenerate(*slot, ykSerial(*serial), *label, *entry, *replace, *mkMode)
		default:
			die(errors.New("key generate --yubikey|--openpgp (key files: mmp-sign key new)"))
		}
	case "key show":
		yk := fs.Bool("yubikey", false, "show the key in a YubiKey slot")
		op := fs.Bool("openpgp", false, "show the signature key of an OpenPGP card")
		slot := fs.String("slot", "9c", "PIV slot")
		serial := fs.String("serial", "", "the card's serial when several are plugged in (YubiKey PIV: decimal; OpenPGP: 8 hex digits)")
		label := fs.String("label", "", "name for the POLICY entry")
		fs.Parse(args)
		if *yk {
			ykShow(*slot, ykSerial(*serial), *label)
			return
		}
		if *op {
			opShow(opSerial(*serial), *label)
			return
		}
		for _, p := range fs.Args() {
			f, err := keyfile.Read(p)
			if err != nil {
				die(err)
			}
			show(p, f)
		}
	case "card status", "card pin":
		op := fs.Bool("openpgp", false, "an OpenPGP card (the only card kind these commands handle)")
		serial := fs.String("serial", "", "the card's serial (8 hex digits) when several are plugged in")
		admin := fs.Bool("admin", false, "card pin: change the admin PIN (PW3) instead of the user PIN (PW1)")
		fs.Parse(args)
		if !*op {
			die(errors.New(cmd + " --openpgp (YubiKey PIV: ykman piv info / ykman piv access)"))
		}
		if cmd == "card status" {
			opStatus(opSerial(*serial))
		} else {
			opPIN(opSerial(*serial), *admin)
		}
	case "card test-sign":
		var keys multi
		fs.Var(&keys, "key", "yubikey[:SLOT][@SERIAL] or openpgp[@SERIAL]")
		var sizes multi
		fs.Var(&sizes, "size", "test message size in bytes (repeat; default 64 and 4096)")
		fs.Parse(args)
		if len(keys) != 1 {
			die(errors.New("card test-sign --key yubikey[:SLOT][@SERIAL]|openpgp[@SERIAL] [--size N]..."))
		}
		testSign(keys[0], sizes)
	case "review":
		fs.Parse(args)
		if fs.NArg() != 1 {
			die(errors.New("review DRAFT"))
		}
		cfg := loadConfig(*home)
		if raw, err := os.ReadFile(fs.Arg(0)); err == nil && signreq.IsRequest(raw) {
			reviewRequest(cfg, raw)
			return
		}
		c := check(fs.Arg(0), cfg)
		fmt.Print(draft.Review(c))
		if c.Revocation != nil {
			if err := journalCheck(*home, cfg, c, "", false); err != nil {
				fmt.Printf("\nJOURNAL CHECK: signing would be refused: %v\n", err)
			} else {
				fmt.Println("\njournal check: passes (the history matches this signer's journal)")
			}
		}
	case "sign":
		var keys multi
		fs.Var(&keys, "key", "key backend: file:PATH, yubikey[:SLOT][@SERIAL] or openpgp[@SERIAL] (repeat for several keys)")
		out := fs.String("out", "", "envelope to write (default: the draft's name with .env)")
		yes := fs.Bool("yes", false, "sign without asking (the review is still printed)")
		restore := fs.Bool("confirm-restore", false, "the journal was restored from a backup: accept it although it is behind the key store copy")
		ksMissing := fs.Bool("confirm-keystore-missing", false, "the key store copy of the journal head is gone (new profile, wiped store): accept the journal as it is and recreate the copy")
		fs.Parse(args)
		if fs.NArg() != 1 || len(keys) == 0 {
			die(errors.New("sign --key file:PATH|yubikey[:SLOT][@SERIAL]|openpgp[@SERIAL]... DRAFT"))
		}
		sign(*home, fs.Arg(0), keys, *out, *yes, *restore, *ksMissing)
	case "journal verify":
		inst := fs.String("installation", "", "installation (default: config.json)")
		fs.Parse(args)
		cfg := loadConfig(*home)
		if *inst == "" {
			*inst = cfg.InstallationID
		}
		if *inst == "" {
			die(errors.New("no installation (mmp-sign init or --installation)"))
		}
		journalVerify(*home, cfg, *inst)
	case "export-history":
		out := fs.String("out", "", "file for the journal's revocation envelopes (JSON array)")
		inst := fs.String("installation", "", "installation (default: config.json)")
		fs.Parse(args)
		cfg := loadConfig(*home)
		if *inst == "" {
			*inst = cfg.InstallationID
		}
		if *out == "" || *inst == "" {
			die(errors.New("--out and an installation (mmp-sign init or --installation) are required"))
		}
		j, err := signjournal.Open(filepath.Join(*home, "journal", *inst), *inst, nil)
		if err != nil {
			die(err)
		}
		h, err := j.History()
		if err != nil {
			die(err)
		}
		raws := make([]json.RawMessage, len(h))
		for i, b := range h {
			raws[i] = b
		}
		b, _ := json.MarshalIndent(raws, "", "  ")
		if err := draft.WriteFileAtomic(*out, append(b, '\n'), 0o644); err != nil {
			die(err)
		}
		fmt.Printf("%d revocation envelopes (journal start seq %d) written to %s, for mmp-admin import-history\n", len(h), j.Start, *out)
	default:
		usage()
	}
}

func policyEntry(f *keyfile.File) []byte {
	b, _ := json.MarshalIndent(map[string]string{"key_id": f.KeyID, "pub": f.Pub, "name": f.Label}, "", "  ")
	return append(b, '\n')
}

func show(path string, f *keyfile.File) {
	fmt.Printf("key file   %s\nkey ID     %s\npublic key %s\nlabel      %q\nkdf        argon2id t=%d m=%d MiB p=%d, xchacha20poly1305\nPOLICY entry:\n%s",
		path, f.KeyID, f.Pub, f.Label, f.KDF.T, f.KDF.MKiB>>10, f.KDF.P, policyEntry(f))
}

// passphrase reads a passphrase from the terminal without echo, or from MMP_SIGN_PASSPHRASE (tests, scripted lab).
func passphrase(prompt string, confirm bool) []byte {
	if p := os.Getenv("MMP_SIGN_PASSPHRASE"); p != "" {
		return []byte(p)
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		die(errors.New("no terminal to read the passphrase from (MMP_SIGN_PASSPHRASE is for tests only)"))
	}
	read := func(p string) []byte {
		fmt.Fprintf(os.Stderr, "%s: ", p)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			die(err)
		}
		return b
	}
	p := read(prompt)
	if confirm && string(read("repeat it")) != string(p) {
		die(errors.New("the passphrases differ"))
	}
	return p
}

func check(path string, cfg Config) *draft.Checked {
	d, err := draft.Load(path)
	if err != nil {
		die(err)
	}
	c, err := draft.Check(d, cfg.InstallationID, cfg.TrustRootKeyIDs)
	if err != nil {
		die(err)
	}
	return c
}

func journalOf(home string, cfg Config, inst string) *signjournal.Journal {
	j, err := signjournal.Open(filepath.Join(home, "journal", inst), inst, cfg.keystore(home))
	if err != nil {
		die(err)
	}
	return j
}

// journalCheck runs the checks of LLD Server 6.1 "mmp-sign journal" for an ordinary revocation and key me.
func journalCheck(home string, cfg Config, c *draft.Checked, me string, restore bool) error {
	j := journalOf(home, cfg, c.Draft.InstallationID)
	ctx, err := j.Context(me, restore)
	if err != nil {
		return fmt.Errorf("%w (no OS key store here? `mmp-sign init --keystore file` is the LAB FALLBACK)", err)
	}
	if c.Revocation.Checkpoint {
		// The whole set again, now with this signer's journal (LLD Server 6.1 step 5, HLD R181, R186).
		_, err := c.VerifyCheckpoint(ctx)
		return err
	}
	return revocation.CheckOrdinary(c.History, draft.RevocationDoc(c.Revocation, c.Digest), ctx)
}

// journalRef is the journal kind and ref of a checked draft (N157).
func journalRef(c *draft.Checked) (kind, ref string, seq int64) {
	switch {
	case c.Policy != nil:
		return signjournal.KindPolicy, strconv.FormatInt(c.Policy.PolicyVersion, 10), 0
	case c.Baseline != nil:
		return signjournal.KindBaseline, strconv.FormatInt(c.Baseline.BaselineVersion, 10), 0
	case c.Task != nil:
		return signjournal.KindTask, c.Task.TaskID + "@" + c.Task.Version, 0
	case c.Catalog != nil:
		return signjournal.KindCatalog, strconv.FormatInt(c.Catalog.Generation, 10), 0
	case c.Config != nil:
		return signjournal.KindConfigItem, c.Config.ItemID + "@" + c.Config.Version, 0
	case c.Revocation.Checkpoint:
		return signjournal.KindCheckpoint, c.Revocation.CheckpointSet + "/" + strconv.FormatInt(c.Revocation.Part, 10), 0
	default:
		return signjournal.KindRevocation, strconv.FormatInt(c.Revocation.RevocationSeq, 10), c.Revocation.RevocationSeq
	}
}

func verifyJournal(j *signjournal.Journal, restore, ksMissing bool) string {
	confirmed, err := j.Verify(restore, ksMissing)
	var se *revocation.SourceError
	switch {
	case errors.As(err, &se) && se.Reason == "keystore_missing":
		die(fmt.Errorf("refused: %w: the journal has %d entries but the %s holds no copy of its head; if you moved to a new "+
			"profile or machine or the store was wiped, check the journal and sign again with --confirm-keystore-missing", err, len(j.Entries), j.Keystore.Name()))
	case errors.As(err, &se) && se.Reason == "journal_rolled_back":
		die(fmt.Errorf("refused: %w: the journal is shorter than, or ends elsewhere than, the copy of its head in the %s; "+
			"if you restored it from a backup, sign again with --confirm-restore", err, j.Keystore.Name()))
	case err != nil:
		die(fmt.Errorf("refused: journal: %w (no OS key store here? `mmp-sign init --keystore file` is the LAB FALLBACK)", err))
	}
	return confirmed
}

// openSigners opens the key backends of --key. Every key must count for c's rule: a key that doesn't is refused
// before its passphrase or PIN is asked for.
func openSigners(keys []string, c *draft.Checked) []signer.Signer {
	var signers []signer.Signer
	for _, k := range keys {
		sp, err := keyspec.Parse(k)
		if err != nil {
			die(err)
		}
		switch sp.Kind {
		case "yubikey":
			s := ykSigner(sp)
			if !c.Rule.Counts(s.KeyID()) {
				die(fmt.Errorf("YubiKey %d key %s doesn't count for this %s under the draft's policy", s.Serial, s.KeyID(), c.Draft.Type))
			}
			signers = append(signers, s)
			continue
		case "openpgp":
			s := opSigner(sp.Serial)
			if !c.Rule.Counts(s.KeyID()) {
				die(fmt.Errorf("OpenPGP card %s key %s doesn't count for this %s under the draft's policy", s.Serial(), s.KeyID(), c.Draft.Type))
			}
			signers = append(signers, s)
			continue
		}
		p := sp.Path
		f, err := keyfile.Read(p)
		if err != nil {
			die(err)
		}
		if !c.Rule.Counts(f.KeyID) {
			die(fmt.Errorf("key %s (%s) doesn't count for this %s under the draft's policy", f.KeyID, p, c.Draft.Type))
		}
		s, err := keyfile.Unlock(p, passphrase("passphrase for "+p+" ("+f.KeyID+")", false))
		if err != nil {
			die(err)
		}
		signers = append(signers, s)
	}
	return signers
}

func sign(home, path string, keys []string, out string, yes, restore, ksMissing bool) {
	cfg := loadConfig(home)
	if raw, err := os.ReadFile(path); err == nil && signreq.IsRequest(raw) {
		signRequest(home, cfg, path, raw, keys, out, yes, restore, ksMissing)
		return
	}
	c := check(path, cfg)
	if c.Draft.Ver < envelope.CurrentVer { // N362: only the digest form from mmp-sign 0.14 on
		die(fmt.Errorf("refused: the draft is envelope ver %d (a signature over the whole object); mmp-sign %s signs only ver %d "+
			"(the digest form, N362): export the draft again with mmp-admin 0.14 or later (default --ver 2)", c.Draft.Ver, version.Product, envelope.CurrentVer))
	}
	signers := openSigners(keys, c)
	j := journalOf(home, cfg, c.Draft.InstallationID)
	fmt.Fprintf(os.Stderr, "journal head copy in the %s: %s\n", j.Keystore.Name(), j.State()) // N258
	confirmed := verifyJournal(j, restore, ksMissing)
	if c.Revocation != nil {
		for _, s := range signers {
			if err := journalCheck(home, cfg, c, s.KeyID(), restore); err != nil {
				die(fmt.Errorf("refused: %w", err))
			}
		}
	}
	fmt.Print(draft.Review(c))
	confirm.Require("mmp-sign", confirm.Sign, yes)
	for _, s := range signers {
		if err := c.Sign(s); err != nil {
			die(err)
		}
	}
	env, err := c.Draft.EnvelopeJSON()
	if err != nil {
		die(err)
	}
	// Journal first: nothing signed leaves this machine unjournaled (N157: every object kind).
	if confirmed != "" {
		if err := j.Confirm(confirmed, time.Now().Unix()); err != nil {
			die(fmt.Errorf("journal: %w", err))
		}
	}
	kind, ref, seq := journalRef(c)
	if err := j.Append(kind, ref, c.Digest, env, seq); err != nil {
		die(fmt.Errorf("journal: %w", err))
	}
	if err := c.Draft.Save(path); err != nil {
		die(err)
	}
	if out == "" {
		out = strings.TrimSuffix(strings.TrimSuffix(path, ".json"), ".draft") + ".env"
	}
	if err := draft.WriteFileAtomic(out, env, 0o644); err != nil {
		die(err)
	}
	fmt.Printf("\nsigned by %d key(s); draft updated (%s), envelope written to %s\n%s\n", len(signers), path, out, c.Rule.Status(c.Valid))
	if c.Complete() {
		fmt.Println("ready for: mmp-admin import " + out)
	} else {
		fmt.Println("pass the draft to the next signer")
	}
}

const helpText = `mmp-sign: offline signing of POLICY, BASELINE, TASK, CONFIG_ITEM, CATALOG, REVOCATION and checkpoint parts (LLD Server 6.1)

  mmp-sign init --installation ID --trust-root-key-id ID... [--keystore os|file]
      configure the installation and the trust root the POLICY chain is verified from; keystore=file is the LAB
      FALLBACK for the journal head copy where no OS key store exists
  mmp-sign key new --out FILE [--label TEXT] [--policy-entry FILE] [--kdf-memory-mib 64] [--kdf-passes 3]
      create a passphrase-protected Ed25519 key file (Argon2id + XChaCha20-Poly1305) and show its key ID
  mmp-sign key show FILE...
      show key ID, public key and POLICY entry (no passphrase needed)
  mmp-sign review DRAFT
      the human-readable review of a draft from mmp-admin export
  mmp-sign sign --key file:PATH|yubikey[:SLOT][@SERIAL]|openpgp[@SERIAL]... [--out ENVELOPE] [--yes] [--confirm-restore]
                [--confirm-keystore-missing] DRAFT
      review, then add signatures to the draft, journal the object and write the envelope for mmp-admin import;
      with M of N keys the draft goes from signer to signer. Unconfigured (no mmp-sign init), only the first
      POLICY of a new installation can be signed
  mmp-sign review REQUEST.mmpreq
  mmp-sign sign --key ... [--out SIGNED] [--yes] REQUEST.mmpreq
      a signing request from the web GUI's builder: one file with the drafts of a round (a task, then the catalog
      that lists it). Each draft gets its own review and its own "Type yes"; a no to the catalog leaves the task
      signed but not offered to devices. Writes REQUEST.mmpsigned, the file to hand back in the GUI
  mmp-sign export-history --out FILE
      the revocation envelopes kept in this signer's journal (for mmp-admin import-history)
  mmp-sign journal verify
      check the journal: hash chain, each entry's envelope against its digest, and the key store copy of its head
      (present, ahead, missing, mismatch); changes nothing, exit 1 on any problem (N258). Every run also logs the
      copy's state to <home>/mmp-sign.log
  mmp-sign key generate --yubikey [--slot 9c] [--serial N] [--label TEXT] [--policy-entry FILE]
                        [--management-key prompt|pin-protected] [--replace-slot]
      generate an Ed25519 key on a YubiKey (PIV, firmware 5.7 or later) with PIN and touch policy always; the key
      never leaves the YubiKey. Prints the key ID, the attestation and the POLICY entry (N344)
  mmp-sign key show --yubikey [--slot 9c] [--serial N]
      the key ID, policy and attestation of a YubiKey slot
  mmp-sign sign --key yubikey[:SLOT][@SERIAL] ... DRAFT
      sign with a YubiKey key (asks the PIN and a touch for every signature); file: and yubikey keys can be mixed
  mmp-sign key generate --openpgp [--serial HEX] [--label TEXT] [--policy-entry FILE] [--replace-key]
      generate an Ed25519 key in an OpenPGP card's signature slot (on the card; never imported); sets the PIN for
      every signature and touch (UIF) where the card has it, and says so if it hasn't. Asks the admin PIN (N359)
  mmp-sign key show --openpgp [--serial HEX]
      the key ID and POLICY entry of an OpenPGP card's signature key (no PIN needed)
  mmp-sign card status --openpgp [--serial HEX]
      the card: serial, maker, version, signature key, touch, PIN retries, maximum command length
  mmp-sign card pin --openpgp [--admin] [--serial HEX]
      change the user PIN (at least 6 characters) or, with --admin, the admin PIN (at least 8)
  mmp-sign card test-sign --key yubikey[:SLOT][@SERIAL]|openpgp[@SERIAL] [--size N]...
      sign the signing input of random test payloads (default 64 and 4096 bytes) as a round does (digest form, N362),
      check each signature with crypto/ed25519 against the card's public key. Nothing is journaled or written (N359)
  mmp-sign sign --key openpgp[@SERIAL] ... DRAFT
      sign with an OpenPGP card (asks the PIN for every signature; touch where set); mixes with file: and yubikey

  every command takes --home DIR (default $MMP_SIGN_HOME, else <user config dir>/mmp-sign)`
