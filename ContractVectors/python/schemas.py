# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
"""Per-type payload schemas, reference implementation (LLD Common v0.18 5.x, 4.3; Client v0.24 8, 9).

Written from the spec text, independently of mmp-common/schema. validate(type, payload) returns
{"code": "", "path": ""} or {"code": "E_SCHEMA", "path": <JSON pointer of the failing member>}.
The payload is the parsed JSON value (the strict parse and the canonical check stay with the canon layer).

Check order (pinned by the vectors, so that both implementations report the same path):
- an object's members are visited in JCS order (UTF-16 code units) over the union of the members present and
  the members the schema declares; for each: unknown -> refuse; absent but required -> refuse; present but
  forbidden (a conditional rule) -> refuse; present -> its value is checked, depth first;
- then the object's cross-member rules, in the order listed;
- an array: its type, then its length, then each item in order, then uniqueness (path of the later duplicate);
- a map: its type, then its size, then each key in JCS order: the key, then its value.
The "spec gap" readings (change list v2.18 N48 onwards) are marked "Nxx" below.
"""
import base64
import json
import re

SCHEMA = "E_SCHEMA"


class Refuse(Exception):
    def __init__(self, path):
        self.path = path


def esc(k):
    return k.replace("~", "~0").replace("/", "~1")


def jcs_key(k):
    return k.encode("utf-16-be")


# ---------------------------------------------------------------- primitives
class Any:
    def check(self, v, path, parent=None):
        pass


class AnyObj:
    def check(self, v, path, parent=None):
        if not isinstance(v, dict):
            raise Refuse(path)


class Int:
    def __init__(self, lo=None, hi=None, choices=None):
        self.lo, self.hi, self.choices = lo, hi, choices

    def check(self, v, path, parent=None):
        if type(v) is not int:
            raise Refuse(path)
        if self.lo is not None and v < self.lo or self.hi is not None and v > self.hi:
            raise Refuse(path)
        if self.choices is not None and v not in self.choices:
            raise Refuse(path)


TIME = Int(lo=0)          # N48: Unix seconds, never negative
POS = Int(lo=1)           # versions, seqs, generations start at 1 (N48)
NONNEG = Int(lo=0)        # counts, durations (N48)


class Bool:
    def check(self, v, path, parent=None):
        if type(v) is not bool:
            raise Refuse(path)


class Const:
    def __init__(self, value):
        self.value = value

    def check(self, v, path, parent=None):
        if type(v) is not type(self.value) or v != self.value:
            raise Refuse(path)


class Str:
    def __init__(self, pattern=None, enum=None, minlen=0, maxlen=None, maxbytes=None, forbid_chars=""):
        self.re = re.compile(pattern) if pattern else None
        self.enum, self.minlen, self.maxlen, self.maxbytes, self.forbid = enum, minlen, maxlen, maxbytes, forbid_chars

    def check(self, v, path, parent=None):
        if type(v) is not str:
            raise Refuse(path)
        if len(v) < self.minlen or self.maxlen is not None and len(v) > self.maxlen:
            raise Refuse(path)
        if self.maxbytes is not None and len(v.encode("utf-8")) > self.maxbytes:
            raise Refuse(path)
        if self.re and not self.re.fullmatch(v):
            raise Refuse(path)
        if self.enum is not None and v not in self.enum:
            raise Refuse(path)
        if any(c in v for c in self.forbid):
            raise Refuse(path)


class B64:
    """base64url without padding, zero trailing bits (Common 3); nbytes: exact decoded length."""

    def __init__(self, nbytes=None, minbytes=1):
        self.nbytes, self.minbytes = nbytes, minbytes

    def check(self, v, path, parent=None):
        if type(v) is not str or not re.fullmatch(r"[A-Za-z0-9_-]*", v) or len(v) % 4 == 1:
            raise Refuse(path)
        raw = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
        if base64.urlsafe_b64encode(raw).decode().rstrip("=") != v:
            raise Refuse(path)
        if self.nbytes is not None and len(raw) != self.nbytes or len(raw) < self.minbytes:
            raise Refuse(path)


def b64len(s):
    return len(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))


class Nullable:
    def __init__(self, inner):
        self.inner = inner

    def check(self, v, path, parent=None):
        if v is not None:
            self.inner.check(v, path)


class Arr:
    def __init__(self, item, minn=0, maxn=None, unique=False):
        self.item, self.minn, self.maxn, self.unique = item, minn, maxn, unique

    def check(self, v, path, parent=None):
        if not isinstance(v, list):
            raise Refuse(path)
        if len(v) < self.minn or self.maxn is not None and len(v) > self.maxn:
            raise Refuse(path)
        for i, x in enumerate(v):
            self.item.check(x, path + "/" + str(i))
        if self.unique:
            seen = set()
            for i, x in enumerate(v):
                k = json.dumps(x, sort_keys=True)       # JSON equality: true is not 1
                if k in seen:
                    raise Refuse(path + "/" + str(i))
                seen.add(k)


class Map:
    def __init__(self, key, value, minn=0, maxn=None):
        self.key, self.value, self.minn, self.maxn = key, value, minn, maxn

    def check(self, v, path, parent=None):
        if not isinstance(v, dict):
            raise Refuse(path)
        if len(v) < self.minn or self.maxn is not None and len(v) > self.maxn:
            raise Refuse(path)
        for k in sorted(v, key=jcs_key):
            p = path + "/" + esc(k)
            self.key.check(k, p)
            self.value.check(v[k], p)


REQ, OPT, FORBID = "req", "opt", "forbid"


class Obj:
    """members: name -> (presence, schema). presence is REQ, OPT or a function(obj) -> REQ/OPT/FORBID.
    schema may be a function(obj) -> schema (a member whose shape depends on a sibling).
    rules: functions(obj, path) -> failing path or None, run after every member passed."""

    def __init__(self, members, rules=()):
        self.members, self.rules = members, list(rules)

    def check(self, v, path, parent=None):
        if not isinstance(v, dict):
            raise Refuse(path)
        for k in sorted(set(v) | set(self.members), key=jcs_key):
            p = path + "/" + esc(k)
            if k not in self.members:
                raise Refuse(p)
            pres, sch = self.members[k]
            if callable(pres):
                pres = pres(v)
            if k not in v:
                if pres == REQ:
                    raise Refuse(p)
                continue
            if pres == FORBID:
                raise Refuse(p)
            if callable(sch) and not hasattr(sch, "check"):
                sch = sch(v)
            sch.check(v[k], p)
        for rule in self.rules:
            bad = rule(v, path)
            if bad is not None:
                raise Refuse(bad)


def req(s):
    return (REQ, s)


def opt(s):
    return (OPT, s)


def when(cond, yes=REQ, no=FORBID):
    return lambda o: yes if cond(o) else no


# ---------------------------------------------------------------- formats (Common 3, 4.3)
UUID = Str(r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
DIGEST = Str(r"sha256:[0-9a-f]{64}")
ED_KID = Str(r"ed25519:[0-9a-f]{32}")
ANY_KID = Str(r"(ed25519|p256):[0-9a-f]{32}")
WA_KID = Str(r"wa:[0-9a-f]{32}")
HEX64 = Str(r"[0-9a-f]{64}")
TASK_ID = Str(r"[a-z0-9][a-z0-9._-]{2,63}")
WINGET_ID = Str(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}")
SEMVER = Str(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
             r"(-((0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
             r"(\+([0-9a-zA-Z-]+(\.[0-9a-zA-Z-]+)*))?")
NAME = Str(minlen=1)
TEXT = Str()
RISK = Str(enum=["read-only", "change", "privileged"])
OS_FAMILY = Str(enum=["debian", "ubuntu", "rhel", "rocky", "alma", "sles", "opensuse", "windows"])
COLLECTOR = Str(enum=["inventory", "health", "logs"])
ACTIONS = ["inventory.collect", "wua.scan", "pkg.list_updates", "logs.collect", "health.collect", "service.status",
           "service.restart", "wua.install", "pkg.upgrade", "system.reboot",
           "client.update", "pkg.install", "pkg.remove", "repo.add", "winget.upgrade"]          # Common 7.3
ACTION = Str(enum=ACTIONS)
WARNINGS = ["W_CLOCK_ROLLBACK", "W_IPC_REJECTED", "W_ISOLATION_UNAVAILABLE", "W_DOWNGRADE", "W_COUNTER_REGRESSION",
            "W_STATE_CORRUPT", "W_STORAGE_FULL", "W_REPO_POLICY", "W_CRASH_LOOP", "W_UPDATE_FAILED",
            "W_OUTBOX_REJECTED", "W_REVOCATION_FORK"]                                           # Common 12
# N72, N90: one reason per self-test row of Client v0.26 6.4 (and 2.1.2); the two-run rows share run_separation,
# the two MMPExecutor firewall rows share firewall_executor
ISOLATION_REASONS = ["cgroup_v2", "selinux_label", "filter_baseline", "ip_filter_deny", "ip_filter_allow", "unprivileged_write", "run_separation", "root_profile", "hardlinks", "unix_socket", "egress_owner_check", "firewall_executor", "firewall_mmp_ro", "s4u_logon", "pipe_owner"]
BOOT = Obj({"id": req(NAME), "time": req(TIME)})                                                 # N55
SERVICE_ACTIVE = Obj({"name": req(NAME), "active": req(Bool())})
TIME_SYNC = Obj({"source": req(TEXT), "synchronized": req(Bool())})


def alg_rules(kid="key_id", pub="pub"):
    """alg is bound to the key (4.2): ed25519 -> 'ed25519:' id, 32-byte key; es256 -> 'p256:' id, 65-byte 0x04 point."""
    def kid_rule(o, path):
        want = "ed25519:" if o["alg"] == "ed25519" else "p256:"
        return None if o[kid].startswith(want) else path + "/" + kid

    def pub_rule(o, path):
        raw = base64.urlsafe_b64decode(o[pub] + "=" * (-len(o[pub]) % 4))
        ok = len(raw) == 32 if o["alg"] == "ed25519" else len(raw) == 65 and raw[0] == 4
        return None if ok else path + "/" + pub
    return [kid_rule, pub_rule] if pub else [kid_rule]


def lt(a, b, strict=True):
    """rule: o[a] < o[b] (or <=); failing path is b."""
    def rule(o, path):
        return None if (o[a] < o[b] if strict else o[a] <= o[b]) else path + "/" + b
    return rule


ALG = Str(enum=["ed25519", "es256"])

# ---------------------------------------------------------------- 5.1 POLICY, 6.4
ORIGIN_KIND = Arr(Str(enum=["browser", "client"]), unique=True)
AAGUID = Str(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")                  # N52
APPROVAL_RULES = Obj({                                                                          # N50: all required
    "rp_id": req(NAME),
    "origins": req(Obj({"browser": req(Arr(NAME)), "client": req(Arr(NAME))})),
    "allowed": req(Obj({k: req(ORIGIN_KIND) for k in ("job", "batch", "standing_approval", "device_record")})),
    "require_distinct_approver": req(Bool()),
    "require_device_bound": req(Bool()),
    "allowed_aaguids": req(Arr(AAGUID, unique=True)),
    "approval_max_age_s": req(POS),
})


def roots_rule(o, path):
    return None if o["threshold"] <= len(o["keys"]) else path + "/threshold"


def signers_rule(o, path):
    n = len(o["catalog_signers"])
    for m in ("change", "privileged", "read-only"):
        if o["catalog_thresholds"][m] > n:
            return path + "/catalog_thresholds/" + m
    return None


POLICY = Obj({
    "policy_version": req(POS),
    "created_at": req(TIME),
    "mode": req(Str(enum=["simple", "hardened"])),
    "roots": req(Obj({"threshold": req(POS),
                      "keys": req(Arr(Obj({"key_id": req(ED_KID), "pub": req(B64(nbytes=32))}), minn=1))},
                     [roots_rule])),
    "catalog_signers": req(Arr(Obj({"key_id": req(ED_KID), "pub": req(B64(nbytes=32)), "name": req(NAME)}))),
    "catalog_thresholds": req(Obj({"read-only": req(POS), "change": req(POS), "privileged": req(POS)})),
    "server_job_keys": req(Arr(Obj({"key_id": req(ANY_KID), "alg": req(ALG), "pub": req(B64()),
                                    "not_before": req(TIME), "not_after": req(TIME)},
                                   alg_rules() + [lt("not_before", "not_after")]), minn=1)),
    "server_tls_cas": req(Arr(Obj({"spki_sha256": req(DIGEST), "cert": req(B64())}), minn=1)),          # N52
    "min_job_policy_version": req(NONNEG),
    "device_cas": req(Arr(B64())),
    "approvers": req(Arr(Obj({
        "key_id": req(WA_KID), "user_id": req(UUID), "display_name": req(NAME), "credential_id": req(B64()),
        "alg": req(Int()), "public_key_spki": req(B64()), "device_bound": req(Bool()), "aaguid": opt(AAGUID),
        "roles": req(Arr(Str(enum=["approve", "request", "device_record", "standing", "break_glass"]), minn=1, unique=True)),
    }))),
    "approval_rules": req(APPROVAL_RULES),
    "risk_floors": opt(Arr(Obj({"task_id": req(TASK_ID), "min_risk": req(RISK)}))),
    "risk_exceptions": opt(Arr(Obj({"task_id": req(TASK_ID), "task_digest": req(DIGEST), "risk": req(Const("change"))}))),
    "min_catalog_generation": req(NONNEG),
    "min_client_security_version": req(NONNEG),
    "time": req(Obj({"tolerance_s": req(NONNEG)})),
    "downgrade_ack": opt(Const(True)),                       # required (true) on a downgrade, otherwise absent
    "checkpoint_anchor": opt(Obj({"set_id": req(UUID), "parts": req(Arr(DIGEST, minn=1)),
                                  "last_seq": req(POS), "head_digest": req(DIGEST)})),
}, [signers_rule])

# ---------------------------------------------------------------- 5.2 BASELINE
HHMM = Str(r"([01][0-9]|2[0-3]):[0-5][0-9]")
WINDOW = Obj({"id": req(NAME), "days": req(Arr(Str(enum=["mon", "tue", "wed", "thu", "fri", "sat", "sun"]), minn=1, unique=True)),
              "start": req(HHMM), "end": req(HHMM), "tz": req(NAME)},
             [lambda o, p: None if o["start"] != o["end"] else p + "/end"])                       # N53
BUFFER = Obj({"max_bytes": req(NONNEG), "max_age_s": req(NONNEG)})
CLASS_BASELINE = Obj({
    "maintenance_windows": req(Arr(WINDOW)),
    "reboot_windows": req(Arr(WINDOW)),
    "enforce_windows": req(Bool()),
    "approval_required_for_change": req(Bool()),
    "allow_standing_approvals": req(Bool()),
    "max_advance_s": req(NONNEG),
    "max_validity_s": req(Obj({"default": req(POS), "privileged": req(POS)})),
    "collector_limits": req(Map(COLLECTOR, Obj({"min_interval_s": req(POS), "max_interval_s": req(POS)},
                                               [lt("min_interval_s", "max_interval_s", strict=False)]))),
    "buffer": req(BUFFER),
    "allowed_log_filter_sets": opt(Arr(DIGEST, unique=True)),
    "allowed_update_sources": req(Arr(Str(enum=["respect", "mmp"]), unique=True)),
    "start_margin_s": req(Map(ACTION, NONNEG)),
    "winget_index_max_age_s": opt(NONNEG),
})
BASELINE = Obj({"baseline_version": req(POS), "created_at": req(TIME), "classes": req(Map(NAME, CLASS_BASELINE))})

# ---------------------------------------------------------------- 5.3 DEVICE_RECORD
DEVICE_RECORD = Obj({
    "device_id": req(UUID), "record_version": req(POS), "classes": req(Arr(NAME, unique=True)),
    "executor_key": req(Obj({"key_id": req(ANY_KID), "alg": req(ALG), "pub": req(B64())}, alg_rules())),
    "os_family": req(OS_FAMILY), "enrolled_at": req(TIME),
})

# ---------------------------------------------------------------- 5.4 TASK, 5.4.1, 5.4.2, 7.2
PARAM_NAME = Str(r"[a-z][a-z0-9_]{0,63}")                                                      # N56
is_t = lambda t: (lambda o: o.get("type") == t)
STRING_SPEC_ITEMS = Obj({"type": req(Const("string")), "pattern": opt(TEXT),
                         "enum": opt(Arr(TEXT, minn=1, unique=True)), "max_len": req(Int(1, 4096))})


def default_rule(o, path):
    """A default must satisfy its own spec (N56)."""
    if "default" not in o:
        return None
    d, t, p = o["default"], o["type"], path + "/default"

    def s_ok(x, spec):
        return type(x) is str and len(x) <= spec["max_len"] and ("enum" not in spec or x in spec["enum"])
    if t == "string":
        return None if s_ok(d, o) else p
    if t == "int":
        return None if type(d) is int and o["min"] <= d <= o["max"] else p
    if t == "bool":
        return None if type(d) is bool else p
    ok = type(d) is list and len(d) <= o["max_items"] and all(s_ok(x, o["items"]) for x in d)
    return None if ok else p


PARAM_SPEC = Obj({
    "type": req(Str(enum=["string", "int", "bool", "string_list"])),
    "pattern": (when(is_t("string"), OPT), TEXT),
    "enum": (when(is_t("string"), OPT), Arr(TEXT, minn=1, unique=True)),
    "max_len": (when(is_t("string")), Int(1, 4096)),
    "min": (when(is_t("int")), Int()),
    "max": (when(is_t("int")), Int()),
    "items": (when(is_t("string_list")), STRING_SPEC_ITEMS),
    "max_items": (when(is_t("string_list")), Int(1, 256)),
    "required": opt(Bool()),
    "default": opt(Any()),
}, [lambda o, p: lt("min", "max", strict=False)(o, p) if o["type"] == "int" else None, default_rule])

HTTPS_PREFIX = Str(r"https://[\x21-\x7e]+")         # ASCII only (V3); full matching rules: artifact.MatchPrefix


def winget_rules():
    def one_of(o, path):
        pubs = len(o.get("publishers", [])) > 0
        hash_only = o.get("hash_only", False) is True
        return None if pubs != hash_only else path + "/hash_only"
    return [one_of]


IDENT_SHA = Obj({"type": req(Const("sha256")), "value": req(DIGEST)})
IDENT_AUTH = Obj({"type": req(Const("authenticode")), "publishers": req(Arr(NAME, minn=1)), "require_timestamp": req(Bool())})
IDENT_WINGET = Obj({
    "type": req(Const("winget-index")), "package_id": req(WINGET_ID),
    "publishers": opt(Arr(NAME)), "hash_only": opt(Bool()),
    "installer_types": req(Arr(Str(enum=["msi", "wix", "exe"]), minn=1, unique=True)),
    "exe_switches": (lambda o: REQ if isinstance(o.get("installer_types"), list) and "exe" in o["installer_types"] else FORBID,
                     Str(maxlen=256, forbid_chars='"&|<>^%')),
}, winget_rules())


def identity_for(parent):
    t = parent.get("identity", {}).get("type") if isinstance(parent.get("identity"), dict) else None
    return {"sha256": IDENT_SHA, "authenticode": IDENT_AUTH, "winget-index": IDENT_WINGET}.get(
        t, Obj({"type": req(Str(enum=["sha256", "authenticode", "winget-index"]))}))


ARTIFACT = Obj({"origins": req(Arr(HTTPS_PREFIX, minn=1)), "redirect_origins": opt(Arr(HTTPS_PREFIX)),
                "identity": req(identity_for)})
SANDBOX = Obj({k: opt(s) for k, s in {                                                          # N57
    "NoNewPrivileges": Bool(), "ProtectSystem": TEXT, "ReadWritePaths": Arr(TEXT), "CapabilityBoundingSet": Arr(TEXT),
    "PrivateDevices": Bool(), "ProtectKernelTunables": Bool(), "ProtectKernelModules": Bool(), "ProtectKernelLogs": Bool(),
    "ProtectControlGroups": Bool(), "RestrictAddressFamilies": Arr(TEXT), "ProtectHome": TEXT}.items()})
is_builtin = lambda o: o.get("kind") == "builtin"
is_script = lambda o: o.get("kind") == "script"
TASK = Obj({
    "task_id": req(TASK_ID), "version": req(SEMVER), "name": req(NAME), "description": opt(TEXT),
    "os": req(Arr(Obj({"family": req(OS_FAMILY), "min_version": req(TEXT)}), minn=1)),
    "kind": req(Str(enum=["builtin", "script"])),
    "action": (when(is_builtin), ACTION),                                                        # N54
    "interpreter": (when(is_script), Str(enum=["powershell", "bash", "sh"])),
    "body": (when(is_script), Str(maxbytes=256 * 1024)),
    "run_as": (when(is_script), Str(enum=["system", "unprivileged"])),
    "sandbox": (when(is_script, OPT), SANDBOX),
    "params": req(Map(PARAM_NAME, PARAM_SPEC)),
    "risk": req(RISK),
    "reboot": req(Str(enum=["never", "may", "always"])),
    "network": req(Str(enum=["none", "repo-egress", "artifact"])),
    "artifact": (when(lambda o: o.get("network") == "artifact"), ARTIFACT),
    "timeout_s": req(Int(1, 86400)),
    "output": req(Obj({"format": req(Str(enum=["text", "json"]))})),         # N77: no schema member in v1
    "idempotent": req(Bool()),
    "expires_at": opt(TIME),
    "client_target": (when(lambda o: is_builtin(o) and o.get("action") == "client.update"),
                      Obj({"version": req(SEMVER), "security_version": req(NONNEG)})),
})

# ---------------------------------------------------------------- 5.5 CONFIG_ITEM, Client 9
UNIT_GLOB = Str(r"[A-Za-z0-9@._:-]+(\*[A-Za-z0-9@._:-]*)?|\*[A-Za-z0-9@._:-]+")   # N59: one '*', anywhere
LOG_FILTERS = Obj({                                                                               # N59
    "linux": opt(Obj({"journald": req(Arr(Obj({"units": opt(Arr(UNIT_GLOB, minn=1)), "priority_max": req(Int(0, 7))})))})),
    "windows": opt(Obj({"eventlog": req(Arr(Obj(
        {"channel": req(NAME), "level_max": opt(Int(0, 5)), "event_ids": opt(Arr(Int(0, 65535), minn=1, maxn=64))},
        [lambda o, p: None if "level_max" in o or "event_ids" in o else p + "/level_max"])))})),
    "exclude": opt(Arr(Obj({"message_regex": req(NAME)}), maxn=32)),
    "redact": opt(Arr(Obj({"pattern": req(NAME), "replace": req(TEXT)}), maxn=32)),
    "max_entry_bytes": req(POS), "daily_cap_bytes": req(POS),
    "on_cap": req(Str(enum=["errors_only", "stop"])),
})
PORTS = Arr(Int(choices=[80, 443]), minn=1, unique=True)
HOST = Str(r"[^*]+")
REPO_PAT = Str(r"\*?[^*]+\*?")
EGRESS_RULES = Obj({
    "hosts": opt(Arr(Obj({"host": req(HOST), "ports": req(PORTS), "purpose": req(NAME)}))),
    "mirror_domains": opt(Arr(Obj({"distro": req(NAME), "domains": req(Arr(Str(r"(\*\.)?[^*]+"), minn=1))}))),
    "internal_repos": opt(Arr(Obj({"host": req(HOST), "cidrs": req(Arr(NAME, minn=1)), "ports": req(PORTS)}))),
    "redirects": opt(Obj({"learn": opt(Bool()), "ttl_s": opt(Int(60, 3600)), "max_hosts_per_task": opt(Int(1, 128))})),
    "freshness": opt(Obj({
        "max_metadata_age_s": opt(NONNEG), "allow_without_valid_until": opt(Arr(HOST)),
        "allow_check_valid_until_off": opt(Arr(HOST)), "require_signed_metadata": opt(Bool()),
        "rpm_update_max_age_s": opt(Int(7 * 86400, 90 * 86400)),
        "update_repos": opt(Arr(REPO_PAT)), "static_repos": opt(Arr(REPO_PAT))})),
})
CONFIG_ITEM = Obj({
    "item_id": req(NAME), "version": req(NAME),
    "kind": req(Str(enum=["log_filters", "egress_rules"])),
    "body": req(lambda o: {"log_filters": LOG_FILTERS, "egress_rules": EGRESS_RULES}.get(o.get("kind"), AnyObj())),
})

# ---------------------------------------------------------------- 5.6 CATALOG (the signed header)
CATALOG = Obj({"generation": req(POS), "created_at": req(TIME), "active": req(Arr(DIGEST, unique=True))})

# ---------------------------------------------------------------- 5.7 REVOCATION
ITEM_REF = {"task_digest": DIGEST, "config_digest": DIGEST, "task_id": TASK_ID, "standing_id": UUID, "approver_key": WA_KID}
REV_ITEM = Obj({"kind": req(Str(enum=list(ITEM_REF))),
                "ref": req(lambda o: ITEM_REF.get(o.get("kind"), TEXT))})                       # N60
is_cp = lambda o: o.get("checkpoint") is True


def part_rules():
    def part_le(o, path):
        return None if o["part"] <= o["parts"] else path + "/part"

    def base(o, path):
        if o["part"] == 1:
            return None if o["checkpoint_base"] == 0 else path + "/checkpoint_base"
        return None if 1 <= o["checkpoint_base"] < o["revocation_seq"] else path + "/checkpoint_base"

    def recovery(o, path):          # R190: part 1 of 1, based on 0
        if o.get("recovery") is True and (o["part"] != 1 or o["parts"] != 1):
            return path + ("/part" if o["part"] != 1 else "/parts")
        return None

    def prev(o, path):              # R181: null exactly for seq 1
        return None if (o["prev_digest"] is None) == (o["revocation_seq"] == 1) else path + "/prev_digest"
    return [lambda o, p: part_le(o, p) if is_cp(o) else None,
            lambda o, p: recovery(o, p) if is_cp(o) else None,
            lambda o, p: base(o, p) if is_cp(o) else None,
            lambda o, p: prev(o, p) if not is_cp(o) else None]


REVOCATION = Obj({
    "revocation_seq": req(POS),
    "items": req(Arr(REV_ITEM)),
    "reason": req(TEXT),
    "checkpoint": opt(Const(True)),                                                               # N61
    "checkpoint_set": (when(is_cp), UUID),
    "part": (when(is_cp), POS),
    "parts": (when(is_cp), POS),
    "checkpoint_base": (when(is_cp), NONNEG),
    "prev_digest": (when(lambda o: not is_cp(o)), Nullable(DIGEST)),
    "head_digest": (when(is_cp), DIGEST),
    "recovery": (when(is_cp, OPT), Const(True)),
}, part_rules())

# ---------------------------------------------------------------- 5.8 JOB
class ParamValue:
    """A job parameter value: string, int, bool or a list of strings (5.4.1); checked against the task's specs later."""

    def check(self, v, path, parent=None):
        if type(v) in (str, int, bool) or type(v) is list and all(type(x) is str for x in v):
            return
        raise Refuse(path)


PARAM_VALUE = ParamValue()
mode_is = lambda m: (lambda o: o.get("mode") == m)
JOB = Obj({
    "job_id": req(UUID), "device_id": req(UUID), "task_digest": req(DIGEST),
    "params": req(Map(PARAM_NAME, PARAM_VALUE)),
    "issued_at": req(TIME), "not_before": req(TIME), "not_after": req(TIME),
    "policy_version": req(POS),
    "authorization": req(Obj({"mode": req(Str(enum=["none", "approval", "standing"])),
                              "standing_id": (when(mode_is("standing")), UUID),
                              "batch_id": (when(mode_is("approval"), OPT), UUID)})),               # N62
    "artifact_ref": opt(Obj({"package_id": req(WINGET_ID), "version": req(NAME), "installer_sha256": req(HEX64)})),
    "after_job": opt(Obj({"job_id": req(UUID), "job_digest": req(DIGEST)})),                    # N232 (slice 12)
}, [lt("not_before", "not_after")])                                                             # N63

# ---------------------------------------------------------------- 5.9 APPROVAL
job_subject = lambda o: "job_digest" in o or not ("batch_root" in o or "count" in o)
APPROVAL = Obj({
    "approval_id": req(UUID), "role": req(Str(enum=["request", "approve"])),
    "subject": req(Obj({"job_digest": (when(job_subject), DIGEST),
                        "batch_root": (when(lambda o: not job_subject(o)), DIGEST),
                        "count": (when(lambda o: not job_subject(o)), Int(1, 10000))})),
    "user_id": req(UUID), "created_at": req(TIME), "expires_at": req(TIME),
    "outside_window": (when(lambda o: o.get("role") == "approve", OPT), Bool()),
}, [lambda o, p: None if o["created_at"] < o["expires_at"] <= o["created_at"] + 86400 else p + "/expires_at"])

# ---------------------------------------------------------------- 5.10 STANDING_APPROVAL
CONSTRAINT = Obj({"enum": opt(Arr(TEXT, minn=1, unique=True)), "pattern": opt(TEXT), "min": opt(Int()), "max": opt(Int()),
                  "max_len": opt(Int(1, 4096)), "max_items": opt(Int(1, 256))})                     # N64
STANDING_APPROVAL = Obj({
    "standing_id": req(UUID), "valid_from": req(TIME), "valid_until": req(TIME),
    "tasks": req(Arr(Obj({"task_id": req(TASK_ID), "task_digests": opt(Arr(DIGEST, minn=1, unique=True)),
                          "param_constraints": opt(Map(PARAM_NAME, CONSTRAINT))}), minn=1)),
    "device_classes": opt(Arr(NAME, unique=True)), "device_ids": opt(Arr(UUID, unique=True)),
    "window_ids": opt(Arr(NAME, unique=True)),
    "max_jobs_per_device_per_day": req(POS), "purpose": req(NAME),
}, [lambda o, p: None if o["valid_from"] < o["valid_until"] <= o["valid_from"] + 90 * 86400 else p + "/valid_until",
    lambda o, p: None if o.get("device_classes") or o.get("device_ids") else p + "/device_classes"])

# ---------------------------------------------------------------- 5.11 SETTINGS, 5.12 CANCEL
SETTINGS = Obj({
    "device_id": req(UUID), "settings_version": req(POS), "issued_at": req(TIME),
    "maintenance_window_ids": req(Arr(NAME, unique=True)),
    "reboot": opt(Obj({"warn_s": req(NONNEG), "postpone_max": req(NONNEG), "required_services": req(Arr(NAME)),
                       "checkin_timeout_s": req(NONNEG)})),
    "collectors": req(Map(COLLECTOR, POS)),
    "scan_interval_s": req(POS), "buffer": req(BUFFER), "log_filter_set": req(DIGEST),
    "update_source": opt(Str(enum=["respect", "mmp"])),
    "start_margin_s": opt(Map(ACTION, NONNEG)),
})
CANCEL = Obj({"device_id": req(UUID), "job_ids": req(Arr(UUID, minn=1, unique=True)), "issued_at": req(TIME)})

# ---------------------------------------------------------------- 5.13 executor-signed types
STATES_STARTED = ("finished", "failed", "interrupted")                                            # N65
state_in = lambda *s: (lambda o: o.get("state") in s)
RESULT = Obj({
    "job_id": req(UUID), "run_id": req(UUID), "device_id": req(UUID), "task_digest": req(DIGEST), "job_digest": req(DIGEST),
    "boot": req(BOOT),
    "started_boot": (when(state_in(*STATES_STARTED)), BOOT),
    "state": req(Str(enum=["queued", "finished", "failed", "interrupted", "refused", "expired", "cancelled"])),
    "refusal_code": (lambda o: REQ if o.get("state") == "refused" else OPT if o.get("state") in ("failed", "expired") else FORBID,
                     Str(r"E_[A-Z_]+")),                                                         # N66
    "exit_code": opt(Int()), "started_at": opt(TIME), "finished_at": opt(TIME),
    "stdout": req(TEXT), "stderr": req(TEXT),
    "stdout_truncated": req(Bool()), "stderr_truncated": req(Bool()), "output_reduced": req(Bool()),
    "structured": (when(lambda o: o.get("state") not in ("queued", "refused", "expired", "cancelled"), OPT), AnyObj()),  # N91
    "structured_error": (lambda o: OPT if o.get("state") == "failed" and "structured" not in o else FORBID,
                         Str(enum=["too_large", "invalid_json", "not_object", "schema"])),            # N89, N94
    "termination": (when(state_in("failed"), OPT), Str(enum=["timeout", "killed"])),               # N89: Common 5.4.3
    "reboot_required": (when(state_in("finished")), Bool()),                                         # N98
    "output_error": opt(Obj({"stream": req(Str(enum=["stdout", "stderr", "result"])),
                             "reason": req(Str(enum=["symlink", "not_regular", "links", "owner", "open"]))})),
}, [lambda o, p: p + "/reboot_required" if o.get("exit_code") in (3010, 1641) and o.get("reboot_required") is False else None])  # N98
REPO = Obj({"id": req(NAME), "manager": req(Str(enum=["apt", "dnf", "zypper"])), "url": req(NAME),
            "revision": req(NONNEG), "revision_source": req(Str(enum=["revision", "timestamp", "date"])),
            "signed_metadata": req(Bool()), "class": req(Str(enum=["update", "static", "unknown"])),
            "age_s": req(NONNEG), "freshness_flags": opt(Arr(NAME))})                             # N67
INVENTORY = Obj({
    "device_id": req(UUID), "seq": req(POS), "kind": req(Str(enum=["full", "delta"])),
    "base_seq": (when(lambda o: o.get("kind") == "delta"), POS),
    "collected_at": req(TIME), "boot": req(BOOT),
    "sections": req(Obj({"os": opt(AnyObj()), "packages": opt(Arr(Any())), "updates": opt(AnyObj()),
                         "reboot_pending": opt(Obj({"pending": req(Bool()), "sources": req(Arr(NAME))})),
                         "update_source": opt(AnyObj()), "repos": opt(Arr(REPO)),
                         "programs": opt(Arr(Any())), "services": opt(Arr(Any()))})),            # N67
}, [lambda o, p: None if o["kind"] != "delta" or o["base_seq"] < o["seq"] else p + "/base_seq"])
LOGBATCH = Obj({
    "device_id": req(UUID), "seq": req(POS), "filter_set": req(DIGEST),
    "entries": req(Arr(Obj({"ts": req(TIME), "source": req(NAME),
                            "level": req(Str(enum=["debug", "info", "warning", "error", "critical"])),
                            "message": req(TEXT),
                            "fields": req(Map(Str(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}"), Str(maxbytes=1024), maxn=32))}))),  # N68, N73
    "dropped_count": req(NONNEG),
    "dropped": req(NONNEG),      # N68: entries dropped at the daily cap since the previous batch; counters are required
})
def one_of_load(o, path):
    """N69: Linux reports load, Windows cpu_percent; the sample carries no OS, so exactly one of the two."""
    if "load" in o and "cpu_percent" in o:
        return path + "/cpu_percent"
    if "load" not in o and "cpu_percent" not in o:
        return path + "/load"
    return None


HEALTH_SAMPLE = {                                                                                  # N69 (decided)
    "collected_at": req(TIME), "boot": req(BOOT),
    "load": opt(Obj({"x100_1m": req(NONNEG), "x100_5m": req(NONNEG), "x100_15m": req(NONNEG)})),
    "cpu_percent": opt(Int(0, 100)),
    "memory": req(Obj({"total_bytes": req(NONNEG), "available_bytes": req(NONNEG)},
                      [lambda o, p: None if o["available_bytes"] <= o["total_bytes"] else p + "/available_bytes"])),
    "disks": req(Arr(Obj({"mount": req(NAME), "total_bytes": req(NONNEG), "free_bytes": req(NONNEG)},
                         [lambda o, p: None if o["free_bytes"] <= o["total_bytes"] else p + "/free_bytes"]), maxn=64)),
    "uptime_s": req(NONNEG), "services": req(Arr(SERVICE_ACTIVE)), "time_sync": req(TIME_SYNC),
}
HEALTH = Obj(dict(HEALTH_SAMPLE, device_id=req(UUID), seq=req(POS)), [one_of_load])


def queued_rules():
    def ids_le(o, path):
        return None if len(o["ids"]) <= o["count"] else path + "/ids"

    def trunc(o, path):
        want = o["count"] > len(o["ids"])
        if o["truncated"] != want or (o["truncated"] and len(o["ids"]) != 1000):
            return path + "/truncated"
        return None
    return [ids_le, trunc]


def unique_member(items, name, path):
    """rule: no two entries share the member name (repeats are removed, N145); fails at the later entry's member."""
    seen = set()
    for i, it in enumerate(items or []):
        if it[name] in seen:
            return "%s/%d/%s" % (path, i, name)
        seen.add(it[name])
    return None


STATUS = Obj({
    "device_id": req(UUID), "seq": req(POS), "client_version": req(NAME),
    "executor_key": req(Obj({"key_id": req(ANY_KID), "alg": req(ALG)}, alg_rules(pub=None))),
    "outbox": req(Obj({"items": req(NONNEG), "bytes": req(NONNEG), "dropped_logs": req(NONNEG), "rejected": req(NONNEG)})),
    "queued_jobs": req(Obj({"count": req(NONNEG), "ids": req(Arr(UUID, maxn=1000, unique=True)), "truncated": req(Bool())},
                           queued_rules())),
    "executor_time": req(TIME), "time_sync": req(TIME_SYNC),
    "held": req(Obj({k: req(NONNEG) for k in ("policy", "baseline", "record", "catalog", "revocation", "settings")})),  # N70
    "time_high_water": req(TIME), "isolation_ok": req(Bool()), "boot": req(BOOT),
    "warnings": req(Arr(Str(enum=WARNINGS), unique=True)),
    "isolation_reasons": (when(lambda o: isinstance(o.get("warnings"), list) and "W_ISOLATION_UNAVAILABLE" in o["warnings"]),
                          Arr(Str(enum=ISOLATION_REASONS), minn=1, maxn=len(ISOLATION_REASONS), unique=True)),          # N72, N74
    "catalog_missing": req(NONNEG),                              # N70: missing catalog item digests
    "key_storage": req(Str(enum=["tpm", "software"])),          # N70: where the agent TLS key lives
    # N145 (20 Nov): JOBs refused at intake authentication (Client 5.3 step 1), never journaled: the object digest
    # (or SHA-256 of the raw envelope), the refusal code, when. Absent when there are none; 1-100 entries; no job_id.
    "intake_rejected": opt(Arr(Obj({"digest": req(DIGEST), "code": req(Str(r"E_[A-Z_]+")), "at": req(TIME)}),
                               minn=1, maxn=100)),
}, [lambda o, p: unique_member(o.get("intake_rejected"), "digest", p + "/intake_rejected")])

# ---------------------------------------------------------------- 5.14 built-in structured results
LINUX_UNIT = r"[A-Za-z0-9@._:-]{1,256}"
WIN_SERVICE = r"[A-Za-z0-9 ._-]{1,256}"
SERVICE_STATUS = Obj({
    "collected_at": req(TIME), "boot": req(BOOT),
    "services": req(Arr(Obj({
        "name": req(Str("(" + LINUX_UNIT + ")|(" + WIN_SERVICE + ")")),
        "exists": req(Bool()),
        "state": req(Str(enum=["running", "stopped", "failed", "starting", "stopping", "unknown"])),
        "since": opt(TIME), "enabled": opt(NAME),
        "start_type": opt(Str(enum=["auto", "delayed-auto", "manual", "disabled"])),
        "main_pid": opt(NONNEG), "exit_code": opt(Int()),
    }, [lambda o, p: None if o["exists"] or o["state"] == "unknown" else p + "/state"]), minn=1, maxn=50)),
})
# N224: a failed reboot may carry structured with a reason and then has neither boot_after nor post_reboot_services.
no_reason = when(lambda o: "reason" not in o)
SYSTEM_REBOOT = Obj({"boot_before": req(BOOT), "boot_after": (no_reason, BOOT), "requested_at": req(TIME),
                     "post_reboot_services": (no_reason, Arr(SERVICE_ACTIVE)),
                     "reason": opt(Str(enum=["not_rebooted", "refused_by_os"]))})
# pkg.list_updates / pkg.upgrade (LLD Client 8.4 "Result data"; slice 9b, N268): lists capped (500; 250 each for an
# upgrade) with truncated; a reason only with empty lists.
PKG_MAX, PKG_MAX_UPGRADE = 500, 250
PKG_REASONS = ["no_package_manager", "package_manager_locked", "refresh_failed", "repo_stale", "list_failed", "upgrade_failed",
               "dpkg_interrupted"]
PKG_NAME = Str(r"[a-z0-9][a-z0-9+._:-]{0,127}")
PKG_VERSION = Str(r"[A-Za-z0-9+._:~^-]{1,100}")
PKG_REPOS = Arr(Obj({"id": req(Str(r"[^\x00-\x1f]{1,128}")), "reason": req(Str(enum=["stale", "unsigned", "valid_until_off"]))}), maxn=100)
PKG_LEARNED = Arr(Str(r"https?://[a-z0-9.-]{1,253}"), maxn=128)
PKG_ENTRY = Obj({"name": req(PKG_NAME), "from": opt(PKG_VERSION), "to": opt(PKG_VERSION)})
def pkg_no_lists_with_reason(*lists):
    return lambda o, p: next((p + "/" + l for l in lists if "reason" in o and o[l]), None)
PKG_LIST_UPDATES = Obj({
    "manager": req(Str(enum=["apt", "dnf", "zypper"])),
    "updates": req(Arr(Obj({"name": req(PKG_NAME), "from": opt(PKG_VERSION), "to": req(PKG_VERSION), "security": req(Bool())}), maxn=PKG_MAX)),
    "security_known": req(Bool()), "truncated": req(Bool()), "repos_refused": req(PKG_REPOS), "learned_hosts": req(PKG_LEARNED),
    "reason": opt(Str(enum=PKG_REASONS)),
}, [pkg_no_lists_with_reason("updates")])
PKG_UPGRADE = Obj({
    "manager": req(Str(enum=["apt", "dnf", "zypper"])), "scope": req(Str(enum=["security", "all", "packages"])),
    "installed": req(Arr(PKG_ENTRY, maxn=PKG_MAX_UPGRADE)), "failed": req(Arr(PKG_ENTRY, maxn=PKG_MAX_UPGRADE)),
    "truncated": req(Bool()), "reboot_required": req(Bool()),
    "audit": req(Obj({"interrupted": req(Bool()), "repaired": req(Bool())})),
    "repos_refused": req(PKG_REPOS), "learned_hosts": req(PKG_LEARNED), "reason": opt(Str(enum=PKG_REASONS)),
}, [pkg_no_lists_with_reason("installed")])
WINGET_UPGRADE = Obj({"package_id": req(WINGET_ID), "version_before": req(TEXT), "version_after": req(TEXT),
                      "installer_type": req(Str(enum=["msi", "wix", "exe"])), "installer_sha256": req(HEX64),
                      "index_version": req(NAME), "exit_code": req(Int()), "reboot_required": req(Bool())})

# wua.scan / wua.install (Common 5.14; LLD Client 8.5; PoC-WinUpdate Result1-9). Readings of the open types: v2.26 N113+.
WU_TEXT = r"[^\x00-\x1f]*"                       # WUA strings: no control characters (N115), so a code point is <= 4 JCS bytes
WU_GUID = Str(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")       # N113: UpdateID, lowercase, no revision
KB = Nullable(Str(r"KB[0-9]{6,8}"))                                                  # N114: as the kbs parameter (8.5); null if none
SOURCE_USED = Str(enum=["wu", "mu", "wsus", "wufb-gpo", "wufb-mdm"])                 # N119: INVENTORY update_source.kind
HELD_BACK = Obj({"paused_until": opt(TIME), "quality_deferral_days": opt(Int(0, 365)),
                 "feature_deferral_days": opt(Int(0, 365)), "deferral_active": req(Bool())})   # N120: as INVENTORY 5.13
# N131: the WSUS URL WUA used, normalized (wua.NormalizeEndpoint): http(s), lower-case scheme and host, optional port,
# optional path without a trailing '/', no userinfo, query or fragment, at most 512 characters
ENDPOINT = Str(r"https?://([a-z0-9]([a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(:[0-9]{1,5})?"
               r"(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*[A-Za-z0-9._~!$&'()*+,;=:@%-])?", maxlen=512)
WUA_MAX_COUNT = 10000                                                                # N130: per result type
WUA_MAX_UPDATES = 100                                                                # N121: worst case 250,510 JCS bytes


def endpoint_by_source(o, path):
    """N131, N133, N139: a URL only with wsus; with wsus it may also be null (WUServer unreadable or not normalizable);
    a null source_used (not established for the whole run) always has a null endpoint, in any state."""
    return None if o["source_endpoint"] is None or o["source_used"] == "wsus" else path + "/source_endpoint"


def unique_update_ids(o, path):
    seen = set()
    for i, u in enumerate(o["updates"]):
        if u["update_id"] in seen:
            return path + "/updates/%d/update_id" % i
        seen.add(u["update_id"])
    return None


def truncated_full(o, path):
    """N121: truncated only when the executor had to cut the list to its 100 most severe updates."""
    return path + "/truncated" if o["truncated"] and len(o["updates"]) != WUA_MAX_UPDATES else None


WUA_SCAN = Obj({
    "source_used": req(Nullable(SOURCE_USED)),                                       # N138, N139: null = source not established for the run
    "source_endpoint": req(Nullable(ENDPOINT)),                                      # N131
    "held_back": req(HELD_BACK),
    "truncated": req(Bool()),                                                        # N121
    "reason": opt(Str(enum=["timeout", "update_server_unavailable"])),              # N126: a failed scan, no updates
    "updates": req(Arr(Obj({
        "update_id": req(WU_GUID),
        "kb": req(KB),
        "title": req(Str(WU_TEXT, minlen=1, maxlen=200)),                            # N115
        "categories": req(Arr(Str(WU_TEXT, minlen=1, maxlen=64), maxn=6, unique=True)),  # N115
        "severity": req(Nullable(Str(enum=["Critical", "Important", "Moderate", "Low"]))),  # N116: MsrcSeverity, null if empty
        "size": req(NONNEG),                                                         # N117: MaxDownloadSize bytes, 0 = unknown
        "reboot": req(Str(enum=["never", "always", "may"])),                         # N118: RebootBehavior 0, 1, 2
    }), maxn=WUA_MAX_UPDATES)),
}, [unique_update_ids, truncated_full, lambda o, p: p + "/updates" if "reason" in o and o["updates"] else None, endpoint_by_source])

failed = lambda o: o.get("result") == "failed"
RESULT_KINDS = ["failed", "installed", "not_applicable", "staged_by_os"]          # JCS order


def counts_match(o, path):
    """N130: rows per result never exceed counts; without truncated they equal them; truncated means more than 100."""
    rows = {k: sum(1 for u in o["updates"] if u["result"] == k) for k in RESULT_KINDS}
    for k in RESULT_KINDS:
        if rows[k] > o["counts"][k] or not o["truncated"] and rows[k] != o["counts"][k]:
            return path + "/counts/" + k
    if o["truncated"] and sum(o["counts"].values()) <= WUA_MAX_UPDATES:
        return path + "/truncated"
    return None


WUA_INSTALL = Obj({
    "source_used": req(Nullable(SOURCE_USED)),                                       # N138, N139: null = source not established for the run
    "source_endpoint": req(Nullable(ENDPOINT)),                                      # N131
    "counts": req(Obj({k: req(Int(0, WUA_MAX_COUNT)) for k in RESULT_KINDS})),      # N130: over all selected updates
    "reboot_required": req(Bool()),
    "truncated": req(Bool()),                                                        # N121
    "reason": opt(Str(enum=["timeout", "update_server_unavailable"])),              # N127: failed before any update was selected
    "updates": req(Arr(Obj({
        "kb": req(KB),
        "update_id": req(WU_GUID),
        "result": req(Str(enum=["installed", "failed", "not_applicable", "staged_by_os"])),
        "hresult": (when(failed, OPT), Str(r"0x[0-9A-F]{8}")),                        # N122: only with failed, 0x + 8 upper hex
        "reason": (when(failed, OPT), Str(enum=["installer_busy", "update_server_unavailable", "download_failed", "timeout"])),
        "installed_by": (lambda o: REQ if o.get("result") == "staged_by_os" else OPT if o.get("result") == "not_applicable" else FORBID,
                         Str(WU_TEXT, minlen=1, maxlen=128)),                        # N123: ClientApplicationID from the history
    }), maxn=WUA_MAX_UPDATES)),
}, [unique_update_ids, truncated_full,
    lambda o, p: p + "/reboot_required" if not o["reboot_required"] and o["counts"]["staged_by_os"] > 0 else None,   # N132: by the counts
    lambda o, p: p + "/updates" if "reason" in o and o["updates"] else None,                       # N127: as wua.scan
    lambda o, p: p + "/reboot_required" if "reason" in o and o["reboot_required"] else None,      # N127: nothing installed
    counts_match, endpoint_by_source])

TYPES = {
    "POLICY": POLICY, "BASELINE": BASELINE, "DEVICE_RECORD": DEVICE_RECORD, "TASK": TASK, "CONFIG_ITEM": CONFIG_ITEM,
    "CATALOG": CATALOG, "REVOCATION": REVOCATION, "JOB": JOB, "APPROVAL": APPROVAL, "STANDING_APPROVAL": STANDING_APPROVAL,
    "SETTINGS": SETTINGS, "CANCEL": CANCEL, "RESULT": RESULT, "INVENTORY": INVENTORY, "LOGBATCH": LOGBATCH,
    "STATUS": STATUS, "HEALTH": HEALTH,
    "ENROLL_PROOF": Obj({"csr_spki_sha256": req(DIGEST), "token_sha256": req(DIGEST)}),  # Common 10.1, review finding #3
    # RESULT.structured of built-in actions (Common 5.14), checked by action name
    "structured/health.collect": Obj(dict(HEALTH_SAMPLE), [one_of_load]), "structured/service.status": SERVICE_STATUS,
    "structured/system.reboot": SYSTEM_REBOOT, "structured/winget.upgrade": WINGET_UPGRADE,
    "structured/wua.scan": WUA_SCAN, "structured/wua.install": WUA_INSTALL,
    "structured/pkg.list_updates": PKG_LIST_UPDATES, "structured/pkg.upgrade": PKG_UPGRADE,  # slice 9b, N268
}


# N71: native log levels -> LOGBATCH level names (Client 10.3)
JOURNALD_LEVELS = {0: "critical", 1: "critical", 2: "critical", 3: "error", 4: "warning", 5: "info", 6: "info", 7: "debug"}
EVENTLOG_LEVELS = {0: "info", 1: "critical", 2: "error", 3: "warning", 4: "info", 5: "debug"}


def log_level(source, n):
    """journald priority or Windows event level -> level name; None (refused) for anything else."""
    table = {"journald": JOURNALD_LEVELS, "eventlog": EVENTLOG_LEVELS}.get(source)
    if table is None or type(n) is not int:
        return None
    return table.get(n)


def builtin_result(action, result):
    """N129: checks of a built-in result that need the whole RESULT payload (already schema-valid, structured already
    checked). (a) R224: a finished wua.install RESULT's reboot_required equals structured.reboot_required (path
    /reboot_required); (b) a wua.* reason only in a failed RESULT, and a failed wua.* RESULT with structured has a reason
    (path /structured/reason; "no updates" with a reason is already the structured schema's rule); (c) the same reason
    rule for system.reboot (N224) and pkg.* (slice 9b, with pkg.upgrade's reboot_required copy as in (a))."""
    if action not in ("wua.scan", "wua.install", "system.reboot", "pkg.list_updates", "pkg.upgrade") or "structured" not in result:
        return {"code": "", "path": ""}
    s, state = result["structured"], result["state"]
    if action in ("wua.install", "pkg.upgrade") and state == "finished" and result["reboot_required"] != s["reboot_required"]:
        return {"code": SCHEMA, "path": "/reboot_required"}
    if ("reason" in s) != (state == "failed"):
        return {"code": SCHEMA, "path": "/structured/reason"}
    return {"code": "", "path": ""}


def validate(typ, payload):
    if typ not in TYPES:
        raise KeyError(typ)
    try:
        TYPES[typ].check(payload, "")
    except Refuse as r:
        return {"code": SCHEMA, "path": r.path}
    return {"code": "", "path": ""}
