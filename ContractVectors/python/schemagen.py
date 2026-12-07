# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
"""Writes testvectors/schema.json, log_level.json (N71), wua_select.json (N121), wua_endpoint.json (N131) and
wua_outcome.json (N130): per-type payload schemas (LLD Common v0.18 5.x; change list v2.18 N48+).

Run: python3 schemagen.py <outdir>   (default ../testvectors). Only writes these five files; never imports gen.py.
Every case states its expected outcome by hand ("ok" or the failing JSON pointer); the generator stops unless
the reference validator in schemas.py agrees.
"""
import base64
import copy
import json
import os
import sys

import ref
import schemas

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "testvectors")
DEL = object()


def U(n):
    return "0193f0a2-0000-7000-8000-%012x" % n


def D(c):
    return "sha256:" + c * 64


def b64(b):
    return base64.urlsafe_b64encode(bytes(b)).decode().rstrip("=")


ED_PUB = b64([7] * 32)
P256_PUB = b64([4] + [9] * 64)
EKID = lambda n: "ed25519:" + ("%02x" % n) * 16
PKID = lambda n: "p256:" + ("%02x" % n) * 16
WKID = lambda n: "wa:" + ("%02x" % n) * 16
BOOT = {"id": "6f1c2d9e-8a7b-4c3d-9e2f-1a2b3c4d5e6f", "time": 1763400000}
T0 = 1763450000


def mut(base, path, value=DEL):
    """Copy of base with the member at JSON pointer path replaced (or deleted)."""
    out = copy.deepcopy(base)
    parts = [p.replace("~1", "/").replace("~0", "~") for p in path.split("/")[1:]]
    cur = out
    for p in parts[:-1]:
        cur = cur[int(p)] if isinstance(cur, list) else cur[p]
    last = parts[-1]
    if isinstance(cur, list):
        if value is DEL:
            del cur[int(last)]
        else:
            cur[int(last)] = value
    elif value is DEL:
        del cur[last]
    else:
        cur[last] = value
    return out


def muts(base, *changes):
    for path, value in changes:
        base = mut(base, path, value)
    return base


# ---------------------------------------------------------------- valid payloads
POLICY = {
    "policy_version": 3, "created_at": T0, "mode": "hardened",
    "roots": {"threshold": 2, "keys": [{"key_id": EKID(1), "pub": ED_PUB}, {"key_id": EKID(2), "pub": ED_PUB}]},
    "catalog_signers": [{"key_id": EKID(3), "pub": ED_PUB, "name": "B"}, {"key_id": EKID(4), "pub": ED_PUB, "name": "C"}],
    "catalog_thresholds": {"read-only": 1, "change": 1, "privileged": 2},
    "server_job_keys": [{"key_id": PKID(5), "alg": "es256", "pub": P256_PUB, "not_before": T0, "not_after": T0 + 86400 * 365},
                        {"key_id": EKID(6), "alg": "ed25519", "pub": ED_PUB, "not_before": T0, "not_after": T0 + 86400 * 30}],
    "server_tls_cas": [{"spki_sha256": D("c"), "cert": b64(b"DER-cert")}],
    "min_job_policy_version": 2, "device_cas": [b64(b"DER-ca")],
    "approvers": [{"key_id": WKID(7), "user_id": U(70), "display_name": "Approver One", "credential_id": b64(b"cred-1"), "alg": -8,
                   "public_key_spki": b64(b"spki"), "device_bound": True, "aaguid": "cb69481e-8ff7-4039-93ec-0a2729a154a8",
                   "roles": ["approve", "device_record"]}],
    "approval_rules": {"rp_id": "mmp.example.com", "origins": {"browser": ["https://mmp.example.com"], "client": ["mmp-approve:"]},
                       "allowed": {"job": ["client"], "batch": ["client"], "standing_approval": ["client"], "device_record": ["client"]},
                       "require_distinct_approver": True, "require_device_bound": False, "allowed_aaguids": [],
                       "approval_max_age_s": 86400},
    "risk_floors": [{"task_id": "pkg-upgrade", "min_risk": "change"}],
    "risk_exceptions": [{"task_id": "fix-perms", "task_digest": D("e"), "risk": "change"}],
    "min_catalog_generation": 4, "min_client_security_version": 1, "time": {"tolerance_s": 300},
}
POLICY_ANCHOR = dict(POLICY, downgrade_ack=True,
                     checkpoint_anchor={"set_id": U(31), "parts": [D("1"), D("2")], "last_seq": 33, "head_digest": D("3")})

WIN = {"id": "nightly", "days": ["mon", "tue", "wed"], "start": "22:00", "end": "04:00", "tz": "Europe/Stockholm"}
CLASS = {"maintenance_windows": [WIN], "reboot_windows": [dict(WIN, id="reboot")], "enforce_windows": True,
         "approval_required_for_change": True, "allow_standing_approvals": False, "max_advance_s": 259200,
         "max_validity_s": {"default": 86400, "privileged": 86400},
         "collector_limits": {"inventory": {"min_interval_s": 3600, "max_interval_s": 86400},
                              "health": {"min_interval_s": 300, "max_interval_s": 300}},
         "buffer": {"max_bytes": 104857600, "max_age_s": 604800}, "allowed_update_sources": ["respect", "mmp"],
         "start_margin_s": {"wua.install": 5400, "pkg.upgrade": 1800}}
BASELINE = {"baseline_version": 2, "created_at": T0, "classes": {"office": CLASS, "servers": dict(copy.deepcopy(CLASS), allowed_log_filter_sets=[D("f")],
                                                                                                    winget_index_max_age_s=604800)}}
DEVICE_RECORD = {"device_id": U(1), "record_version": 1, "classes": ["office"],
                 "executor_key": {"key_id": EKID(8), "alg": "ed25519", "pub": ED_PUB}, "os_family": "ubuntu", "enrolled_at": T0}

TASK_SCRIPT = {
    "task_id": "disk-report", "version": "1.2.0", "name": "Disk report", "description": "df -h",
    "os": [{"family": "ubuntu", "min_version": "22.04"}], "kind": "script", "interpreter": "bash",
    "body": "df -h \"$MMP_P_MOUNT\"\n", "run_as": "unprivileged",
    "params": {"mount": {"type": "string", "pattern": "/[a-z/]*", "max_len": 256, "default": "/"},
               "depth": {"type": "int", "min": 1, "max": 5, "required": False, "default": 2},
               "human": {"type": "bool", "default": True},
               "exclude": {"type": "string_list", "items": {"type": "string", "max_len": 64, "enum": ["tmpfs", "overlay"]},
                           "max_items": 4, "default": ["tmpfs"]}},
    "risk": "read-only", "reboot": "never", "network": "none", "timeout_s": 300,
    "output": {"format": "json"}, "idempotent": True,
}
TASK_ROOT = dict(TASK_SCRIPT, task_id="fix-perms", run_as="system", risk="change", params={},
                 sandbox={"NoNewPrivileges": True, "ProtectSystem": "strict", "ReadWritePaths": ["/var/lib/app/"],
                          "RestrictAddressFamilies": ["AF_INET"], "ProtectHome": "yes"}, output={"format": "text"})
TASK_BUILTIN = {"task_id": "client-update", "version": "2.0.1", "name": "Client update",
                "os": [{"family": "windows", "min_version": "10.0.17763"}], "kind": "builtin", "action": "client.update",
                "params": {}, "risk": "privileged", "reboot": "never", "network": "artifact",
                "artifact": {"origins": ["https://downloads.example.com/mmp/"],
                             "identity": {"type": "sha256", "value": D("a")}},
                "timeout_s": 1800, "output": {"format": "text"}, "idempotent": True,
                "client_target": {"version": "2.0.1", "security_version": 3}}
WINGET_IDENT = {"type": "winget-index", "package_id": "7zip.7zip", "publishers": [], "hash_only": True,
                "installer_types": ["msi", "wix", "exe"], "exe_switches": "/S"}
TASK_WINGET = dict(TASK_BUILTIN, task_id="winget-7zip", action="winget.upgrade", risk="privileged", reboot="may",
                   artifact={"origins": ["https://github.com/ip7z/7zip/releases/download/"],
                             "redirect_origins": ["https://release-assets.githubusercontent.com/"], "identity": WINGET_IDENT})
del TASK_WINGET["client_target"]

LOG_BODY = {"linux": {"journald": [{"priority_max": 4}, {"units": ["sshd.service", "mmp-*.service"], "priority_max": 6}]},
            "windows": {"eventlog": [{"channel": "System", "level_max": 3}, {"channel": "Security", "event_ids": [4625, 4740, 1102]}]},
            "exclude": [{"message_regex": "^pam_unix\\(cron:session\\)"}],
            "redact": [{"pattern": "(?i)(password|token|secret)=\\S+", "replace": "$1=***"}],
            "max_entry_bytes": 8192, "daily_cap_bytes": 20971520, "on_cap": "errors_only"}
EGRESS_BODY = {"hosts": [{"host": "objects.githubusercontent.com", "ports": [443], "purpose": "redirect target"}],
               "mirror_domains": [{"distro": "rocky", "domains": ["*.rockylinux.org"]}],
               "internal_repos": [{"host": "repo.corp.example", "cidrs": ["10.20.5.0/24"], "ports": [443, 80]}],
               "redirects": {"learn": True, "ttl_s": 600, "max_hosts_per_task": 32},
               "freshness": {"max_metadata_age_s": 1209600, "allow_without_valid_until": ["repo.corp.example"],
                             "require_signed_metadata": False, "rpm_update_max_age_s": 2592000, "update_repos": ["*-updates"]}}
CONFIG_LOG = {"item_id": "logs-default", "version": "3", "kind": "log_filters", "body": LOG_BODY}
CONFIG_EGRESS = {"item_id": "egress-extra", "version": "1", "kind": "egress_rules", "body": EGRESS_BODY}
CATALOG = {"generation": 12, "created_at": T0, "active": [D("1"), D("2"), D("3")]}

REV1 = {"revocation_seq": 1, "items": [{"kind": "task_digest", "ref": D("a")}], "reason": "bad build", "prev_digest": None}
REV5 = {"revocation_seq": 5, "items": [{"kind": "task_id", "ref": "t-backup-legacy"}, {"kind": "standing_id", "ref": U(5)},
                                       {"kind": "approver_key", "ref": WKID(9)}, {"kind": "config_digest", "ref": D("b")}],
        "reason": "signer left", "prev_digest": D("4")}
CP1 = {"revocation_seq": 20, "items": [{"kind": "task_digest", "ref": D("a")}], "reason": "checkpoint", "checkpoint": True,
       "checkpoint_set": U(20), "part": 1, "parts": 2, "checkpoint_base": 0, "head_digest": D("5")}
CP2 = dict(CP1, revocation_seq=33, part=2, checkpoint_base=20, items=[], head_digest=D("6"))
RECOVERY = {"checkpoint": True, "checkpoint_base": 0, "checkpoint_set": "0193f0a2-7c1e-7d40-9a51-3c2b8e6f0a11",
            "items": [{"kind": "task_digest", "ref": D("a")}, {"kind": "task_id", "ref": "t-backup-legacy"}], "part": 1, "parts": 1,
            "reason": "server recovery 2026-11-18: revocation 25 lost, X declared from incident record", "recovery": True,
            "revocation_seq": 31, "head_digest": "sha256:436a0ff91f877c12abc8bc9c202ccd13789ceb5b29fb11b02d63882837c33688"}

JOB = {"job_id": U(100), "device_id": U(1), "task_digest": D("a"), "params": {"mount": "/var", "depth": 3, "human": False, "exclude": ["tmpfs"]},
       "issued_at": T0, "not_before": T0, "not_after": T0 + 86400, "policy_version": 3, "authorization": {"mode": "none"}}
JOB_WINGET = dict(JOB, params={}, authorization={"mode": "approval", "batch_id": U(101)},
                  artifact_ref={"package_id": "7zip.7zip", "version": "24.09", "installer_sha256": "d" * 64})
JOB_STANDING = dict(JOB, authorization={"mode": "standing", "standing_id": U(102)})
APPROVAL = {"approval_id": U(200), "role": "approve", "subject": {"job_digest": D("a")}, "user_id": U(70),
            "created_at": T0, "expires_at": T0 + 3600, "outside_window": True}
APPROVAL_BATCH = dict(APPROVAL, role="request", subject={"batch_root": D("b"), "count": 120})
del APPROVAL_BATCH["outside_window"]
STANDING = {"standing_id": U(300), "valid_from": T0, "valid_until": T0 + 90 * 86400,
            "tasks": [{"task_id": "disk-report", "task_digests": [D("a")],
                       "param_constraints": {"mount": {"enum": ["/", "/var"]}, "depth": {"min": 1, "max": 3}}}],
            "device_classes": ["office"], "window_ids": ["nightly"], "max_jobs_per_device_per_day": 4, "purpose": "daily disk report"}
SETTINGS = {"device_id": U(1), "settings_version": 7, "issued_at": T0, "maintenance_window_ids": ["nightly"],
            "reboot": {"warn_s": 600, "postpone_max": 2, "required_services": ["sshd.service"], "checkin_timeout_s": 900},
            "collectors": {"inventory": 21600, "health": 300, "logs": 60}, "scan_interval_s": 43200,
            "buffer": {"max_bytes": 52428800, "max_age_s": 604800}, "log_filter_set": D("f"), "update_source": "mmp",
            "start_margin_s": {"wua.install": 7200}}
CANCEL = {"device_id": U(1), "job_ids": [U(100), U(101)], "issued_at": T0}

RESULT_QUEUED = {"job_id": U(100), "run_id": U(400), "device_id": U(1), "task_digest": D("a"), "job_digest": D("b"), "boot": BOOT,
                 "state": "queued", "stdout": "", "stderr": "", "stdout_truncated": False, "stderr_truncated": False,
                 "output_reduced": False}
RESULT_FINISHED = dict(RESULT_QUEUED, state="finished", started_boot=BOOT, exit_code=0, started_at=T0, finished_at=T0 + 5,
                       stdout="ok\n", structured={"reboot_required": False})
RESULT_FINISHED["reboot_required"] = False                                     # N98: required with finished
RESULT_INTERRUPTED = muts(RESULT_FINISHED, ("/state", "interrupted"), ("/reboot_required", DEL))
RESULT_FAILED = dict(RESULT_QUEUED, state="failed", started_boot=BOOT, exit_code=1, refusal_code="E_ISOLATION",
                     output_error={"stream": "result", "reason": "symlink"})
RESULT_REFUSED = dict(RESULT_QUEUED, state="refused", refusal_code="E_SIG_JOB")

INV_FULL = {"device_id": U(1), "seq": 41, "kind": "full", "collected_at": T0, "boot": BOOT,
            "sections": {"os": {"name": "Ubuntu", "version": "24.04"}, "packages": [["bash", "5.2", "amd64"]],
                         "updates": {"pending": []}, "reboot_pending": {"pending": False, "sources": []},
                         "repos": [{"id": "noble-updates", "manager": "apt", "url": "https://archive.ubuntu.com/ubuntu",
                                    "revision": T0 - 3600, "revision_source": "date", "signed_metadata": True, "class": "update",
                                    "age_s": 3600, "freshness_flags": []}],
                         "services": [{"name": "sshd.service", "state": "running"}]}}
INV_DELTA = {"device_id": U(1), "seq": 42, "kind": "delta", "base_seq": 41, "collected_at": T0 + 21600, "boot": BOOT,
             "sections": {"reboot_pending": {"pending": True, "sources": ["needrestart"]}}}
LOGBATCH = {"device_id": U(1), "seq": 101, "filter_set": D("f"), "dropped_count": 0, "dropped": 0,
            "entries": [{"ts": T0, "source": "sshd.service", "level": "warning", "message": "Failed password", "fields": {"_PID": "812"}},
                        {"ts": T0 + 1, "source": "System", "level": "critical", "message": "disk failure", "fields": {}}]}
SAMPLE = {"collected_at": T0, "boot": BOOT, "load": {"x100_1m": 12, "x100_5m": 30, "x100_15m": 25},
          "memory": {"total_bytes": 8 << 30, "available_bytes": 5 << 30},
          "disks": [{"mount": "/", "total_bytes": 64 << 30, "free_bytes": 30 << 30}], "uptime_s": 50000,
          "services": [{"name": "sshd.service", "active": True}], "time_sync": {"source": "chrony", "synchronized": True}}
HEALTH = dict(SAMPLE, device_id=U(1), seq=9)
STATUS = {"device_id": U(1), "seq": 1234, "client_version": "1.4.2", "executor_key": {"key_id": PKID(8), "alg": "es256"},
          "outbox": {"items": 3, "bytes": 4096, "dropped_logs": 0, "rejected": 0},
          "queued_jobs": {"count": 2, "ids": [U(100), U(101)], "truncated": False}, "executor_time": T0,
          "time_sync": {"source": "chrony", "synchronized": True},
          "held": {"policy": 3, "baseline": 2, "record": 1, "catalog": 12, "revocation": 33, "settings": 7},
          "time_high_water": T0 - 10, "isolation_ok": True, "boot": BOOT, "warnings": ["W_REPO_POLICY"],
          "catalog_missing": 0, "key_storage": "tpm"}
SVC = {"collected_at": T0, "boot": BOOT,
       "services": [{"name": "sshd.service", "exists": True, "state": "running", "since": T0 - 100, "enabled": "enabled", "main_pid": 812},
                    {"name": "W32Time", "exists": True, "state": "stopped", "start_type": "manual", "exit_code": 0},
                    {"name": "nope.service", "exists": False, "state": "unknown"}]}
REBOOT = {"boot_before": BOOT, "boot_after": {"id": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", "time": T0 + 120},
          "requested_at": T0 + 60, "post_reboot_services": [{"name": "sshd.service", "active": True}]}
WINGET_RES = {"package_id": "7zip.7zip", "version_before": "23.01", "version_after": "24.09", "installer_type": "msi",
              "installer_sha256": "d" * 64, "index_version": "2026.1118.0400.1", "exit_code": 0, "reboot_required": False}

# ---------------------------------------------------------------- cases: (name, type, payload, expected path or "ok")
C = []


def ok(name, typ, p):
    C.append((name, typ, p, "ok"))


def bad(name, typ, p, path):
    C.append((name, typ, p, path))


# POLICY
ok("POLICY valid, no optional members except risk lists", "POLICY", POLICY)
ok("POLICY valid with downgrade_ack and checkpoint_anchor", "POLICY", POLICY_ANCHOR)
bad("POLICY not an object", "POLICY", [POLICY], "")
bad("POLICY missing policy_version", "POLICY", mut(POLICY, "/policy_version"), "/policy_version")
bad("POLICY missing approval_rules", "POLICY", mut(POLICY, "/approval_rules"), "/approval_rules")
bad("POLICY unknown member", "POLICY", mut(POLICY, "/note", "x"), "/note")
bad("POLICY case variant of a member is unknown", "POLICY", mut(POLICY, "/Mode", "simple"), "/Mode")
bad("POLICY policy_version 0 (versions start at 1, N48)", "POLICY", mut(POLICY, "/policy_version", 0), "/policy_version")
bad("POLICY policy_version as a string", "POLICY", mut(POLICY, "/policy_version", "3"), "/policy_version")
bad("POLICY policy_version as a boolean", "POLICY", mut(POLICY, "/policy_version", True), "/policy_version")
bad("POLICY negative created_at (N48)", "POLICY", mut(POLICY, "/created_at", -1), "/created_at")
bad("POLICY mode outside the enum", "POLICY", mut(POLICY, "/mode", "Hardened"), "/mode")
bad("POLICY root key with a p256 key id (roots are Ed25519)", "POLICY", mut(POLICY, "/roots/keys/1/key_id", PKID(2)), "/roots/keys/1/key_id")
bad("POLICY root pub not 32 bytes", "POLICY", mut(POLICY, "/roots/keys/0/pub", b64([7] * 31)), "/roots/keys/0/pub")
bad("POLICY root pub with base64 padding", "POLICY", mut(POLICY, "/roots/keys/0/pub", ED_PUB + "="), "/roots/keys/0/pub")
bad("POLICY root threshold above the number of root keys (N51)", "POLICY", mut(POLICY, "/roots/threshold", 3), "/roots/threshold")
bad("POLICY privileged threshold above the number of catalog signers (N51)", "POLICY",
    mut(POLICY, "/catalog_thresholds/privileged", 3), "/catalog_thresholds/privileged")
bad("POLICY catalog threshold 0", "POLICY", mut(POLICY, "/catalog_thresholds/read-only", 0), "/catalog_thresholds/read-only")
bad("POLICY catalog_thresholds missing change", "POLICY", mut(POLICY, "/catalog_thresholds/change"), "/catalog_thresholds/change")
bad("POLICY server job key es256 with an ed25519 key id (alg bound to key)", "POLICY",
    mut(POLICY, "/server_job_keys/0/key_id", EKID(5)), "/server_job_keys/0/key_id")
bad("POLICY server job key es256 with a 32-byte pub", "POLICY", mut(POLICY, "/server_job_keys/0/pub", ED_PUB), "/server_job_keys/0/pub")
bad("POLICY server job key es256 pub not an uncompressed point (0x02 prefix)", "POLICY",
    mut(POLICY, "/server_job_keys/0/pub", b64([2] + [9] * 64)), "/server_job_keys/0/pub")
bad("POLICY server job key alg outside the enum", "POLICY", mut(POLICY, "/server_job_keys/1/alg", "rs256"), "/server_job_keys/1/alg")
bad("POLICY server job key not_after not after not_before (N63)", "POLICY",
    mut(POLICY, "/server_job_keys/1/not_after", T0), "/server_job_keys/1/not_after")
bad("POLICY no server job keys", "POLICY", mut(POLICY, "/server_job_keys", []), "/server_job_keys")
bad("POLICY server TLS CA spki_sha256 as bare hex (N52)", "POLICY", mut(POLICY, "/server_tls_cas/0/spki_sha256", "c" * 64),
    "/server_tls_cas/0/spki_sha256")
bad("POLICY approver role outside the enum", "POLICY", mut(POLICY, "/approvers/0/roles/1", "admin"), "/approvers/0/roles/1")
bad("POLICY approver role repeated", "POLICY", mut(POLICY, "/approvers/0/roles/1", "approve"), "/approvers/0/roles/1")
bad("POLICY approver key id not wa:", "POLICY", mut(POLICY, "/approvers/0/key_id", EKID(7)), "/approvers/0/key_id")
bad("POLICY approver aaguid in upper case (N52)", "POLICY", mut(POLICY, "/approvers/0/aaguid", "CB69481E-8FF7-4039-93EC-0A2729A154A8"),
    "/approvers/0/aaguid")
bad("POLICY approval_rules without require_device_bound (N50)", "POLICY", mut(POLICY, "/approval_rules/require_device_bound"),
    "/approval_rules/require_device_bound")
bad("POLICY approval_rules allowed origin kind outside the enum", "POLICY", mut(POLICY, "/approval_rules/allowed/job/0", "app"),
    "/approval_rules/allowed/job/0")
bad("POLICY risk_exceptions risk other than change", "POLICY", mut(POLICY, "/risk_exceptions/0/risk", "read-only"), "/risk_exceptions/0/risk")
bad("POLICY risk_floors task_id breaks the task_id pattern", "POLICY", mut(POLICY, "/risk_floors/0/task_id", "Pkg"), "/risk_floors/0/task_id")
bad("POLICY time without tolerance_s", "POLICY", mut(POLICY, "/time", {}), "/time/tolerance_s")
bad("POLICY downgrade_ack false (only true or absent)", "POLICY", mut(POLICY, "/downgrade_ack", False), "/downgrade_ack")
bad("POLICY checkpoint_anchor without head_digest", "POLICY", mut(POLICY_ANCHOR, "/checkpoint_anchor/head_digest"),
    "/checkpoint_anchor/head_digest")
bad("POLICY checkpoint_anchor with no parts", "POLICY", mut(POLICY_ANCHOR, "/checkpoint_anchor/parts", []), "/checkpoint_anchor/parts")
bad("POLICY checkpoint_anchor set_id not a UUIDv7", "POLICY", mut(POLICY_ANCHOR, "/checkpoint_anchor/set_id", "cp-1"),
    "/checkpoint_anchor/set_id")
bad("POLICY two errors: the first in JCS order is reported (catalog_signers before mode)", "POLICY",
    muts(POLICY, ("/mode", "x"), ("/catalog_signers/0/name", 5)), "/catalog_signers/0/name")

# BASELINE
ok("BASELINE valid, two classes", "BASELINE", BASELINE)
bad("BASELINE missing classes", "BASELINE", mut(BASELINE, "/classes"), "/classes")
bad("BASELINE class missing enforce_windows", "BASELINE", mut(BASELINE, "/classes/office/enforce_windows"), "/classes/office/enforce_windows")
bad("BASELINE window start not HH:MM", "BASELINE", mut(BASELINE, "/classes/office/maintenance_windows/0/start", "24:00"),
    "/classes/office/maintenance_windows/0/start")
bad("BASELINE window with start equal to end (N53)", "BASELINE", mut(BASELINE, "/classes/office/reboot_windows/0/end", "22:00"),
    "/classes/office/reboot_windows/0/end")
bad("BASELINE window day outside the enum", "BASELINE", mut(BASELINE, "/classes/office/maintenance_windows/0/days/2", "Wed"),
    "/classes/office/maintenance_windows/0/days/2")
bad("BASELINE window with no days", "BASELINE", mut(BASELINE, "/classes/office/maintenance_windows/0/days", []),
    "/classes/office/maintenance_windows/0/days")
bad("BASELINE collector_limits for an unknown collector", "BASELINE",
    mut(BASELINE, "/classes/office/collector_limits/metrics", {"min_interval_s": 60, "max_interval_s": 60}),
    "/classes/office/collector_limits/metrics")
bad("BASELINE collector min_interval_s above max_interval_s", "BASELINE",
    mut(BASELINE, "/classes/office/collector_limits/health/min_interval_s", 600), "/classes/office/collector_limits/health/max_interval_s")
bad("BASELINE allowed_update_sources outside the enum", "BASELINE", mut(BASELINE, "/classes/office/allowed_update_sources/1", "wsus"),
    "/classes/office/allowed_update_sources/1")
bad("BASELINE start_margin_s for an action that doesn't exist", "BASELINE",
    mut(BASELINE, "/classes/office/start_margin_s/apt.upgrade", 60), "/classes/office/start_margin_s/apt.upgrade")
bad("BASELINE start_margin_s negative", "BASELINE", mut(BASELINE, "/classes/office/start_margin_s/pkg.upgrade", -1),
    "/classes/office/start_margin_s/pkg.upgrade")
bad("BASELINE class with an empty name", "BASELINE", mut(BASELINE, "/classes/", CLASS), "/classes/")
bad("BASELINE max_validity_s.privileged 0", "BASELINE", mut(BASELINE, "/classes/servers/max_validity_s/privileged", 0),
    "/classes/servers/max_validity_s/privileged")

# DEVICE_RECORD
ok("DEVICE_RECORD valid (ed25519 executor key)", "DEVICE_RECORD", DEVICE_RECORD)
ok("DEVICE_RECORD valid (es256 executor key)", "DEVICE_RECORD", mut(DEVICE_RECORD, "/executor_key", {"key_id": PKID(8), "alg": "es256", "pub": P256_PUB}))
bad("DEVICE_RECORD missing executor_key", "DEVICE_RECORD", mut(DEVICE_RECORD, "/executor_key"), "/executor_key")
bad("DEVICE_RECORD device_id upper case", "DEVICE_RECORD", mut(DEVICE_RECORD, "/device_id", U(1).upper()), "/device_id")
bad("DEVICE_RECORD device_id UUIDv4", "DEVICE_RECORD", mut(DEVICE_RECORD, "/device_id", "0193f0a2-0000-4000-8000-000000000001"), "/device_id")
bad("DEVICE_RECORD os_family outside the enum", "DEVICE_RECORD", mut(DEVICE_RECORD, "/os_family", "fedora"), "/os_family")
bad("DEVICE_RECORD ed25519 executor key with a p256 key id", "DEVICE_RECORD", mut(DEVICE_RECORD, "/executor_key/key_id", PKID(8)),
    "/executor_key/key_id")
bad("DEVICE_RECORD classes repeated", "DEVICE_RECORD", mut(DEVICE_RECORD, "/classes", ["office", "office"]), "/classes/1")

# TASK
ok("TASK script with every parameter type", "TASK", TASK_SCRIPT)
ok("TASK root script with a sandbox", "TASK", TASK_ROOT)
ok("TASK builtin client.update with client_target", "TASK", TASK_BUILTIN)
ok("TASK builtin winget.upgrade with a winget-index identity", "TASK", TASK_WINGET)
bad("TASK missing task_id", "TASK", mut(TASK_SCRIPT, "/task_id"), "/task_id")
bad("TASK task_id too short", "TASK", mut(TASK_SCRIPT, "/task_id", "ab"), "/task_id")
bad("TASK version not SemVer", "TASK", mut(TASK_SCRIPT, "/version", "1.2"), "/version")
bad("TASK version with a leading zero", "TASK", mut(TASK_SCRIPT, "/version", "1.02.0"), "/version")
ok("TASK version with pre-release and build metadata", "TASK", mut(TASK_SCRIPT, "/version", "1.2.0-rc.1+build.5"))
bad("TASK timeout_s 0", "TASK", mut(TASK_SCRIPT, "/timeout_s", 0), "/timeout_s")
bad("TASK timeout_s 86401", "TASK", mut(TASK_SCRIPT, "/timeout_s", 86401), "/timeout_s")
bad("TASK no os entries", "TASK", mut(TASK_SCRIPT, "/os", []), "/os")
bad("TASK os entry without min_version (N49)", "TASK", mut(TASK_SCRIPT, "/os/0/min_version"), "/os/0/min_version")
bad("TASK script with an action (builtin only, N54)", "TASK", mut(TASK_SCRIPT, "/action", "pkg.upgrade"), "/action")
bad("TASK script without interpreter (N54)", "TASK", mut(TASK_SCRIPT, "/interpreter"), "/interpreter")
bad("TASK script without body", "TASK", mut(TASK_SCRIPT, "/body"), "/body")
bad("TASK script without run_as", "TASK", mut(TASK_SCRIPT, "/run_as"), "/run_as")
bad("TASK script body over 256 KiB", "TASK", mut(TASK_SCRIPT, "/body", "x" * (256 * 1024 + 1)), "/body")
ok("TASK script body exactly 256 KiB", "TASK", mut(TASK_SCRIPT, "/body", "x" * (256 * 1024)))
bad("TASK builtin without action", "TASK", mut(TASK_BUILTIN, "/action"), "/action")
bad("TASK builtin with an unknown action", "TASK", mut(TASK_BUILTIN, "/action", "rm.rf"), "/action")
bad("TASK builtin with a body (script only)", "TASK", mut(TASK_BUILTIN, "/body", "x"), "/body")
bad("TASK builtin with a sandbox (script only)", "TASK", mut(TASK_BUILTIN, "/sandbox", {}), "/sandbox")
bad("TASK sandbox with an unknown property (N57)", "TASK", mut(TASK_ROOT, "/sandbox/PrivateNetwork", True), "/sandbox/PrivateNetwork")
bad("TASK client.update without client_target", "TASK", mut(TASK_BUILTIN, "/client_target"), "/client_target")
bad("TASK client_target on another action (N54)", "TASK", mut(TASK_WINGET, "/client_target", {"version": "1.0.0", "security_version": 1}),
    "/client_target")
bad("TASK network artifact without artifact", "TASK", mut(TASK_BUILTIN, "/artifact"), "/artifact")
bad("TASK artifact while network isn't artifact (N54)", "TASK", mut(TASK_SCRIPT, "/artifact", TASK_BUILTIN["artifact"]), "/artifact")
bad("TASK artifact origin over http", "TASK", mut(TASK_BUILTIN, "/artifact/origins/0", "http://downloads.example.com/mmp/"),
    "/artifact/origins/0")
bad("TASK artifact origin non-ASCII (V3)", "TASK", mut(TASK_BUILTIN, "/artifact/origins/0", "https://döwnloads.example.com/"),
    "/artifact/origins/0")
bad("TASK sha256 identity value not a digest", "TASK", mut(TASK_BUILTIN, "/artifact/identity/value", "a" * 64), "/artifact/identity/value")
bad("TASK identity type unknown", "TASK", mut(TASK_BUILTIN, "/artifact/identity", {"type": "md5"}), "/artifact/identity/type")
bad("TASK winget identity with publishers and hash_only both", "TASK",
    mut(TASK_WINGET, "/artifact/identity/publishers", ["CN=Igor Pavlov"]), "/artifact/identity/hash_only")
bad("TASK winget identity with neither publishers nor hash_only", "TASK",
    mut(TASK_WINGET, "/artifact/identity/hash_only", False), "/artifact/identity/hash_only")
ok("TASK winget identity with publishers only", "TASK",
   muts(TASK_WINGET, ("/artifact/identity/publishers", ["CN=Igor Pavlov"]), ("/artifact/identity/hash_only", DEL)))
bad("TASK winget installer_types with msix", "TASK", mut(TASK_WINGET, "/artifact/identity/installer_types/0", "msix"),
    "/artifact/identity/installer_types/0")
bad("TASK winget installer_types empty", "TASK", muts(TASK_WINGET, ("/artifact/identity/installer_types", []),
                                                     ("/artifact/identity/exe_switches", DEL)),
    "/artifact/identity/installer_types")
bad("TASK winget exe listed without exe_switches", "TASK", mut(TASK_WINGET, "/artifact/identity/exe_switches"),
    "/artifact/identity/exe_switches")
bad("TASK winget exe_switches without exe", "TASK", mut(TASK_WINGET, "/artifact/identity/installer_types", ["msi"]),
    "/artifact/identity/exe_switches")
bad("TASK winget exe_switches with a forbidden character", "TASK", mut(TASK_WINGET, "/artifact/identity/exe_switches", "/S & calc"),
    "/artifact/identity/exe_switches")
bad("TASK winget exe_switches 257 characters", "TASK", mut(TASK_WINGET, "/artifact/identity/exe_switches", "/" * 257),
    "/artifact/identity/exe_switches")
bad("TASK winget package_id breaks the pattern", "TASK", mut(TASK_WINGET, "/artifact/identity/package_id", ".7zip"),
    "/artifact/identity/package_id")
bad("TASK output json with a schema (N77: no such member in v1)", "TASK", mut(TASK_SCRIPT, "/output/schema", {"type": "object"}), "/output/schema")
bad("TASK output text with a schema", "TASK", mut(TASK_ROOT, "/output/schema", {}), "/output/schema")
bad("TASK output format outside the enum", "TASK", mut(TASK_SCRIPT, "/output/format", "yaml"), "/output/format")
bad("TASK output without format", "TASK", mut(TASK_SCRIPT, "/output", {}), "/output/format")
bad("TASK parameter name with upper case (N56)", "TASK", mut(TASK_SCRIPT, "/params/Mount", {"type": "bool"}), "/params/Mount")
bad("TASK string parameter without max_len", "TASK", mut(TASK_SCRIPT, "/params/mount/max_len"), "/params/mount/max_len")
bad("TASK string parameter max_len 4097", "TASK", mut(TASK_SCRIPT, "/params/mount/max_len", 4097), "/params/mount/max_len")
bad("TASK int parameter without max", "TASK", mut(TASK_SCRIPT, "/params/depth/max"), "/params/depth/max")
bad("TASK int parameter with min above max", "TASK", mut(TASK_SCRIPT, "/params/depth/min", 6), "/params/depth/max")
bad("TASK int parameter with a key of the string type", "TASK", mut(TASK_SCRIPT, "/params/depth/max_len", 4), "/params/depth/max_len")
bad("TASK bool parameter with an enum", "TASK", mut(TASK_SCRIPT, "/params/human/enum", ["yes"]), "/params/human/enum")
bad("TASK string_list max_items 257", "TASK", mut(TASK_SCRIPT, "/params/exclude/max_items", 257), "/params/exclude/max_items")
bad("TASK string_list items not a string spec", "TASK", mut(TASK_SCRIPT, "/params/exclude/items/type", "int"), "/params/exclude/items/type")
bad("TASK parameter type outside the enum", "TASK", mut(TASK_SCRIPT, "/params/human/type", "object"), "/params/human/type")
bad("TASK int default outside min..max (N56)", "TASK", mut(TASK_SCRIPT, "/params/depth/default", 9), "/params/depth/default")
bad("TASK string default longer than max_len", "TASK", mut(TASK_SCRIPT, "/params/mount/default", "/" * 257), "/params/mount/default")
bad("TASK string_list default not in the items enum", "TASK", mut(TASK_SCRIPT, "/params/exclude/default", ["ext4"]),
    "/params/exclude/default")
bad("TASK bool default as a string", "TASK", mut(TASK_SCRIPT, "/params/human/default", "true"), "/params/human/default")
bad("TASK risk outside the enum", "TASK", mut(TASK_SCRIPT, "/risk", "low"), "/risk")
bad("TASK idempotent as 1", "TASK", mut(TASK_SCRIPT, "/idempotent", 1), "/idempotent")

# CONFIG_ITEM
ok("CONFIG_ITEM log_filters, the Client 9.1 example", "CONFIG_ITEM", CONFIG_LOG)
ok("CONFIG_ITEM egress_rules, the Client 9.2 example", "CONFIG_ITEM", CONFIG_EGRESS)
bad("CONFIG_ITEM missing body", "CONFIG_ITEM", mut(CONFIG_LOG, "/body"), "/body")
bad("CONFIG_ITEM kind outside the enum", "CONFIG_ITEM", mut(CONFIG_LOG, "/kind", "scripts"), "/kind")
bad("CONFIG_ITEM log_filters body under kind egress_rules", "CONFIG_ITEM", mut(CONFIG_LOG, "/kind", "egress_rules"), "/body/daily_cap_bytes")
bad("CONFIG_ITEM journald priority_max 8", "CONFIG_ITEM", mut(CONFIG_LOG, "/body/linux/journald/0/priority_max", 8),
    "/body/linux/journald/0/priority_max")
bad("CONFIG_ITEM unit with two stars (one allowed, N59)", "CONFIG_ITEM", mut(CONFIG_LOG, "/body/linux/journald/1/units/1", "mmp-*.serv*"),
    "/body/linux/journald/1/units/1")
bad("CONFIG_ITEM eventlog rule with neither level_max nor event_ids (N59)", "CONFIG_ITEM",
    mut(CONFIG_LOG, "/body/windows/eventlog/0/level_max"), "/body/windows/eventlog/0/level_max")
bad("CONFIG_ITEM 65 event_ids", "CONFIG_ITEM", mut(CONFIG_LOG, "/body/windows/eventlog/1/event_ids", list(range(1, 66))),
    "/body/windows/eventlog/1/event_ids")
bad("CONFIG_ITEM 33 redact rules", "CONFIG_ITEM", mut(CONFIG_LOG, "/body/redact", [{"pattern": "a", "replace": ""}] * 33), "/body/redact")
bad("CONFIG_ITEM on_cap outside the enum", "CONFIG_ITEM", mut(CONFIG_LOG, "/body/on_cap", "drop"), "/body/on_cap")
bad("CONFIG_ITEM egress port 8080", "CONFIG_ITEM", mut(CONFIG_EGRESS, "/body/hosts/0/ports/0", 8080), "/body/hosts/0/ports/0")
bad("CONFIG_ITEM egress wildcard host outside mirror_domains", "CONFIG_ITEM", mut(CONFIG_EGRESS, "/body/hosts/0/host", "*.github.com"),
    "/body/hosts/0/host")
bad("CONFIG_ITEM mirror domain with a star in the middle", "CONFIG_ITEM", mut(CONFIG_EGRESS, "/body/mirror_domains/0/domains/0", "a.*.org"),
    "/body/mirror_domains/0/domains/0")
bad("CONFIG_ITEM redirects ttl_s 59", "CONFIG_ITEM", mut(CONFIG_EGRESS, "/body/redirects/ttl_s", 59), "/body/redirects/ttl_s")
bad("CONFIG_ITEM rpm_update_max_age_s 91 days", "CONFIG_ITEM", mut(CONFIG_EGRESS, "/body/freshness/rpm_update_max_age_s", 91 * 86400),
    "/body/freshness/rpm_update_max_age_s")
ok("CONFIG_ITEM egress_rules with every block absent (redirects: defaults)", "CONFIG_ITEM", mut(CONFIG_EGRESS, "/body", {}))

# CATALOG
ok("CATALOG header valid", "CATALOG", CATALOG)
ok("CATALOG header with an empty active set", "CATALOG", mut(CATALOG, "/active", []))
bad("CATALOG missing generation", "CATALOG", mut(CATALOG, "/generation"), "/generation")
bad("CATALOG digest repeated in active", "CATALOG", mut(CATALOG, "/active/2", D("1")), "/active/2")
bad("CATALOG active digest in upper-case hex", "CATALOG", mut(CATALOG, "/active/0", "sha256:" + "A" * 64), "/active/0")
bad("CATALOG embedded objects (no such member)", "CATALOG", mut(CATALOG, "/objects", []), "/objects")

# REVOCATION
ok("REVOCATION ordinary seq 1 with prev_digest null", "REVOCATION", REV1)
ok("REVOCATION ordinary seq 5, every item kind", "REVOCATION", REV5)
ok("REVOCATION checkpoint part 1 of 2", "REVOCATION", CP1)
ok("REVOCATION checkpoint part 2 of 2, empty items", "REVOCATION", CP2)
ok("REVOCATION recovery part, the published example of Common 5.7", "REVOCATION", RECOVERY)
bad("REVOCATION missing reason", "REVOCATION", mut(REV5, "/reason"), "/reason")
bad("REVOCATION missing items", "REVOCATION", mut(REV5, "/items"), "/items")
bad("REVOCATION revocation_seq 0", "REVOCATION", mut(REV1, "/revocation_seq", 0), "/revocation_seq")
bad("REVOCATION item kind outside the enum", "REVOCATION", mut(REV5, "/items/0/kind", "job_id"), "/items/0/kind")
bad("REVOCATION task_digest item whose ref isn't a digest (N60)", "REVOCATION", mut(REV1, "/items/0/ref", "t-backup"), "/items/0/ref")
bad("REVOCATION approver_key item whose ref isn't a wa: key id", "REVOCATION", mut(REV5, "/items/2/ref", EKID(9)), "/items/2/ref")
bad("REVOCATION standing_id item whose ref isn't a UUIDv7", "REVOCATION", mut(REV5, "/items/1/ref", "standing-5"), "/items/1/ref")
bad("REVOCATION ordinary without prev_digest", "REVOCATION", mut(REV5, "/prev_digest"), "/prev_digest")
bad("REVOCATION ordinary seq 1 without prev_digest (null must be explicit)", "REVOCATION", mut(REV1, "/prev_digest"), "/prev_digest")
bad("REVOCATION ordinary seq 5 with prev_digest null", "REVOCATION", mut(REV5, "/prev_digest", None), "/prev_digest")
bad("REVOCATION ordinary seq 1 with a prev_digest", "REVOCATION", mut(REV1, "/prev_digest", D("0")), "/prev_digest")
bad("REVOCATION ordinary with head_digest (checkpoints only)", "REVOCATION", mut(REV5, "/head_digest", D("4")), "/head_digest")
bad("REVOCATION ordinary with checkpoint_set (checkpoints only)", "REVOCATION", mut(REV5, "/checkpoint_set", U(20)), "/checkpoint_set")
bad("REVOCATION ordinary with part/parts", "REVOCATION", muts(REV5, ("/part", 1), ("/parts", 1)), "/part")
bad("REVOCATION ordinary with recovery (only with checkpoint)", "REVOCATION", mut(REV5, "/recovery", True), "/recovery")
bad("REVOCATION checkpoint false (N61: only true or absent)", "REVOCATION", mut(REV5, "/checkpoint", False), "/checkpoint")
bad("REVOCATION checkpoint with prev_digest (ordinary only)", "REVOCATION", mut(CP2, "/prev_digest", D("5")), "/prev_digest")
bad("REVOCATION checkpoint without head_digest", "REVOCATION", mut(CP2, "/head_digest"), "/head_digest")
bad("REVOCATION checkpoint with head_digest null", "REVOCATION", mut(CP2, "/head_digest", None), "/head_digest")
bad("REVOCATION checkpoint without checkpoint_set", "REVOCATION", mut(CP1, "/checkpoint_set"), "/checkpoint_set")
bad("REVOCATION checkpoint without checkpoint_base", "REVOCATION", mut(CP1, "/checkpoint_base"), "/checkpoint_base")
bad("REVOCATION checkpoint without parts", "REVOCATION", mut(CP1, "/parts"), "/parts")
bad("REVOCATION checkpoint part 0", "REVOCATION", mut(CP1, "/part", 0), "/part")
bad("REVOCATION checkpoint part 3 of 2", "REVOCATION", mut(CP2, "/part", 3), "/part")
bad("REVOCATION checkpoint part 1 based above 0", "REVOCATION", mut(CP1, "/checkpoint_base", 5), "/checkpoint_base")
bad("REVOCATION checkpoint part 2 based on 0", "REVOCATION", mut(CP2, "/checkpoint_base", 0), "/checkpoint_base")
bad("REVOCATION checkpoint part 2 based at its own seq", "REVOCATION", mut(CP2, "/checkpoint_base", 33), "/checkpoint_base")
bad("REVOCATION checkpoint_set not a UUIDv7", "REVOCATION", mut(CP1, "/checkpoint_set", "cp-20"), "/checkpoint_set")
bad("REVOCATION recovery false (only true or absent)", "REVOCATION", mut(RECOVERY, "/recovery", False), "/recovery")
bad("REVOCATION recovery part 2 of 2 (R190: exactly one part)", "REVOCATION", muts(RECOVERY, ("/part", 2), ("/parts", 2), ("/checkpoint_base", 20)),
    "/part")
bad("REVOCATION recovery part 1 of 2", "REVOCATION", mut(RECOVERY, "/parts", 2), "/parts")
bad("REVOCATION recovery part based above 0", "REVOCATION", mut(RECOVERY, "/checkpoint_base", 30), "/checkpoint_base")

# JOB
ok("JOB valid, authorization none, every parameter value type", "JOB", JOB)
ok("JOB winget with artifact_ref, approved in a batch", "JOB", JOB_WINGET)
ok("JOB under a standing approval", "JOB", JOB_STANDING)
bad("JOB missing policy_version", "JOB", mut(JOB, "/policy_version"), "/policy_version")
bad("JOB missing not_after", "JOB", mut(JOB, "/not_after"), "/not_after")
bad("JOB not_after equal to not_before (N63)", "JOB", mut(JOB, "/not_after", T0), "/not_after")
bad("JOB parameter value is an object (nested objects aren't supported)", "JOB", mut(JOB, "/params/mount", {"path": "/"}), "/params/mount")
bad("JOB parameter list with an integer", "JOB", mut(JOB, "/params/exclude", ["tmpfs", 1]), "/params/exclude")
bad("JOB authorization mode outside the enum", "JOB", mut(JOB, "/authorization/mode", "auto"), "/authorization/mode")
bad("JOB standing mode without standing_id (N62)", "JOB", mut(JOB_STANDING, "/authorization/standing_id"), "/authorization/standing_id")
bad("JOB standing_id with mode none", "JOB", mut(JOB, "/authorization/standing_id", U(102)), "/authorization/standing_id")
bad("JOB batch_id with mode standing", "JOB", mut(JOB_STANDING, "/authorization/batch_id", U(101)), "/authorization/batch_id")
bad("JOB a Merkle proof inside the job (F1: it travels next to it)", "JOB", mut(JOB_WINGET, "/authorization/proof", []), "/authorization/proof")
# N232 (slice 12): after_job, the job this one follows
AJ = {"job_id": U(103), "job_digest": D("e")}
ok("JOB with after_job (N232)", "JOB", dict(JOB, after_job=AJ))
bad("JOB after_job without job_digest (N232)", "JOB", dict(JOB, after_job={"job_id": U(103)}), "/after_job/job_digest")
bad("JOB after_job without job_id (N232)", "JOB", dict(JOB, after_job={"job_digest": D("e")}), "/after_job/job_id")
bad("JOB after_job job_id not a UUID (N232)", "JOB", dict(JOB, after_job=dict(AJ, job_id="job-1")), "/after_job/job_id")
bad("JOB after_job digest without the sha256: prefix (N232)", "JOB", dict(JOB, after_job=dict(AJ, job_digest="e" * 64)), "/after_job/job_digest")
bad("JOB after_job with an extra member (N232)", "JOB", dict(JOB, after_job=dict(AJ, state="finished")), "/after_job/state")
bad("JOB after_job not an object (N232)", "JOB", dict(JOB, after_job=U(103)), "/after_job")
bad("JOB installer_sha256 with the sha256: prefix", "JOB", mut(JOB_WINGET, "/artifact_ref/installer_sha256", D("d")),
    "/artifact_ref/installer_sha256")

# APPROVAL
ok("APPROVAL approve of one job with outside_window", "APPROVAL", APPROVAL)
ok("APPROVAL request for a batch", "APPROVAL", APPROVAL_BATCH)
bad("APPROVAL missing user_id", "APPROVAL", mut(APPROVAL, "/user_id"), "/user_id")
bad("APPROVAL subject with job_digest and count", "APPROVAL", mut(APPROVAL, "/subject/count", 1), "/subject/count")
bad("APPROVAL batch subject without count", "APPROVAL", mut(APPROVAL_BATCH, "/subject/count"), "/subject/count")
bad("APPROVAL empty subject", "APPROVAL", mut(APPROVAL, "/subject", {}), "/subject/job_digest")
bad("APPROVAL batch count 10001", "APPROVAL", mut(APPROVAL_BATCH, "/subject/count", 10001), "/subject/count")
bad("APPROVAL expires_at more than 86400 s after created_at", "APPROVAL", mut(APPROVAL, "/expires_at", T0 + 86401), "/expires_at")
ok("APPROVAL expires_at exactly 86400 s after created_at", "APPROVAL", mut(APPROVAL, "/expires_at", T0 + 86400))
bad("APPROVAL expires_at equal to created_at", "APPROVAL", mut(APPROVAL, "/expires_at", T0), "/expires_at")
bad("APPROVAL outside_window in a request", "APPROVAL", mut(APPROVAL_BATCH, "/outside_window", False), "/outside_window")
bad("APPROVAL role outside the enum", "APPROVAL", mut(APPROVAL_BATCH, "/role", "standing"), "/role")
bad("APPROVAL role outside the enum with outside_window: outside_window reported first (JCS order)", "APPROVAL",
    mut(APPROVAL, "/role", "standing"), "/outside_window")

# STANDING_APPROVAL
ok("STANDING_APPROVAL valid", "STANDING_APPROVAL", STANDING)
ok("STANDING_APPROVAL by device ids only", "STANDING_APPROVAL", muts(STANDING, ("/device_classes", DEL), ("/device_ids", [U(1)])))
bad("STANDING_APPROVAL validity over 90 days", "STANDING_APPROVAL", mut(STANDING, "/valid_until", T0 + 90 * 86400 + 1), "/valid_until")
bad("STANDING_APPROVAL neither device_classes nor device_ids", "STANDING_APPROVAL", mut(STANDING, "/device_classes"), "/device_classes")
bad("STANDING_APPROVAL empty device_classes and no device_ids", "STANDING_APPROVAL", mut(STANDING, "/device_classes", []), "/device_classes")
bad("STANDING_APPROVAL no tasks", "STANDING_APPROVAL", mut(STANDING, "/tasks", []), "/tasks")
bad("STANDING_APPROVAL param constraint with a type (only narrowing keys, N64)", "STANDING_APPROVAL",
    mut(STANDING, "/tasks/0/param_constraints/depth/type", "int"), "/tasks/0/param_constraints/depth/type")
bad("STANDING_APPROVAL missing purpose", "STANDING_APPROVAL", mut(STANDING, "/purpose"), "/purpose")
bad("STANDING_APPROVAL outside_window (standing approvals never carry it)", "STANDING_APPROVAL", mut(STANDING, "/outside_window", True),
    "/outside_window")

# SETTINGS, CANCEL
ok("SETTINGS valid", "SETTINGS", SETTINGS)
bad("SETTINGS missing log_filter_set", "SETTINGS", mut(SETTINGS, "/log_filter_set"), "/log_filter_set")
bad("SETTINGS collector unknown", "SETTINGS", mut(SETTINGS, "/collectors/metrics", 60), "/collectors/metrics")
bad("SETTINGS collector interval 0", "SETTINGS", mut(SETTINGS, "/collectors/logs", 0), "/collectors/logs")
bad("SETTINGS update_source outside the enum", "SETTINGS", mut(SETTINGS, "/update_source", "wsus"), "/update_source")
bad("SETTINGS reboot block without required_services", "SETTINGS", mut(SETTINGS, "/reboot/required_services"), "/reboot/required_services")
ok("CANCEL valid", "CANCEL", CANCEL)
bad("CANCEL no job ids", "CANCEL", mut(CANCEL, "/job_ids", []), "/job_ids")
bad("CANCEL job id repeated", "CANCEL", mut(CANCEL, "/job_ids/1", U(100)), "/job_ids/1")

# RESULT
ok("RESULT queued", "RESULT", RESULT_QUEUED)
ok("RESULT finished with started_boot and structured", "RESULT", RESULT_FINISHED)
ok("RESULT failed with output_error and a refusal code", "RESULT", RESULT_FAILED)
ok("RESULT refused with its refusal code", "RESULT", RESULT_REFUSED)
bad("RESULT missing boot", "RESULT", mut(RESULT_QUEUED, "/boot"), "/boot")
bad("RESULT missing stdout_truncated", "RESULT", mut(RESULT_QUEUED, "/stdout_truncated"), "/stdout_truncated")
bad("RESULT finished without started_boot (R153, N65)", "RESULT", mut(RESULT_FINISHED, "/started_boot"), "/started_boot")
bad("RESULT interrupted without started_boot", "RESULT", mut(RESULT_INTERRUPTED, "/started_boot"),
    "/started_boot")
bad("RESULT queued with started_boot (not started yet)", "RESULT", mut(RESULT_QUEUED, "/started_boot", BOOT), "/started_boot")
bad("RESULT refused without refusal_code (N66)", "RESULT", mut(RESULT_REFUSED, "/refusal_code"), "/refusal_code")
bad("RESULT finished with a refusal_code", "RESULT", mut(RESULT_FINISHED, "/refusal_code", "E_PARAMS"), "/refusal_code")
bad("RESULT refusal_code not an E_ code", "RESULT", mut(RESULT_REFUSED, "/refusal_code", "W_CLOCK_ROLLBACK"), "/refusal_code")
bad("RESULT state outside the enum", "RESULT", mut(RESULT_QUEUED, "/state", "running"), "/state")
bad("RESULT output_error stream outside the enum", "RESULT", mut(RESULT_FAILED, "/output_error/stream", "stdin"), "/output_error/stream")
bad("RESULT output_error reason outside the enum", "RESULT", mut(RESULT_FAILED, "/output_error/reason", "fifo"), "/output_error/reason")
bad("RESULT boot without time", "RESULT", mut(RESULT_QUEUED, "/boot/time"), "/boot/time")
bad("RESULT boot id empty (N55)", "RESULT", mut(RESULT_QUEUED, "/boot/id", ""), "/boot/id")
bad("RESULT a seq (RESULT has none)", "RESULT", mut(RESULT_QUEUED, "/seq", 1), "/seq")
# N89: termination and structured_error (Common 5.4.3: termination only on failed)
ok("RESULT failed by timeout", "RESULT", mut(RESULT_FAILED, "/termination", "timeout"))
ok("RESULT failed, killed", "RESULT", mut(RESULT_FAILED, "/termination", "killed"))
bad("RESULT termination outside the enum", "RESULT", mut(RESULT_FAILED, "/termination", "oom"), "/termination")
for st, base in (("finished", RESULT_FINISHED), ("interrupted", RESULT_INTERRUPTED),
                 ("cancelled", mut(RESULT_QUEUED, "/state", "cancelled")), ("queued", RESULT_QUEUED)):
    bad("RESULT termination with state " + st + " (only failed, Common 5.4.3)", "RESULT", mut(base, "/termination", "timeout"), "/termination")
for e in ("too_large", "invalid_json", "not_object", "schema"):
    ok("RESULT failed with structured_error " + e, "RESULT", mut(RESULT_FAILED, "/structured_error", e))
bad("RESULT structured_error outside the enum", "RESULT", mut(RESULT_FAILED, "/structured_error", "empty"), "/structured_error")
bad("RESULT structured_error together with structured", "RESULT", muts(RESULT_FAILED, ("/structured", {}), ("/structured_error", "too_large")),
    "/structured_error")
bad("RESULT structured_error on a finished result", "RESULT", muts(RESULT_FINISHED, ("/structured", DEL), ("/structured_error", "invalid_json")),
    "/structured_error")
bad("RESULT structured_error on a refused result", "RESULT", mut(RESULT_REFUSED, "/structured_error", "not_object"), "/structured_error")
bad("RESULT structured_error schema together with structured (N94)", "RESULT",
    muts(RESULT_FAILED, ("/structured", {"services": []}), ("/structured_error", "schema")), "/structured_error")
for st, base in (("finished", mut(RESULT_FINISHED, "/structured")), ("interrupted", mut(RESULT_INTERRUPTED, "/structured")),
                 ("refused", RESULT_REFUSED), ("queued", RESULT_QUEUED)):
    bad("RESULT structured_error schema with state " + st + " (N94: only failed)", "RESULT", mut(base, "/structured_error", "schema"), "/structured_error")
ok("RESULT failed by timeout with structured_error", "RESULT", muts(RESULT_FAILED, ("/termination", "timeout"), ("/structured_error", "too_large")))
# N91: no structured result for jobs that never ran
for st, base in (("queued", RESULT_QUEUED), ("refused", RESULT_REFUSED), ("expired", mut(RESULT_QUEUED, "/state", "expired")),
                 ("cancelled", mut(RESULT_QUEUED, "/state", "cancelled"))):
    bad("RESULT structured with state " + st + " (N91)", "RESULT", mut(base, "/structured", {"x": "1"}), "/structured")
ok("RESULT failed with a structured result (a built-in's, N91)", "RESULT", mut(RESULT_FAILED, "/structured", {"services": []}))
ok("RESULT interrupted with a structured result", "RESULT", RESULT_INTERRUPTED)
# N98: reboot_required, set by the executor, required with finished, forbidden otherwise
ok("RESULT finished with reboot_required true", "RESULT", mut(RESULT_FINISHED, "/reboot_required", True))
ok("RESULT finished with exit 3010 and reboot_required true", "RESULT", muts(RESULT_FINISHED, ("/exit_code", 3010), ("/reboot_required", True)))
ok("RESULT finished with exit 1641 and reboot_required true", "RESULT", muts(RESULT_FINISHED, ("/exit_code", 1641), ("/reboot_required", True)))
bad("RESULT finished without reboot_required (N98)", "RESULT", mut(RESULT_FINISHED, "/reboot_required"), "/reboot_required")
bad("RESULT reboot_required as a string", "RESULT", mut(RESULT_FINISHED, "/reboot_required", "false"), "/reboot_required")
bad("RESULT reboot_required as 0", "RESULT", mut(RESULT_FINISHED, "/reboot_required", 0), "/reboot_required")
bad("RESULT finished, exit 3010 with reboot_required false (a script can't override the exit code)", "RESULT",
    mut(RESULT_FINISHED, "/exit_code", 3010), "/reboot_required")
bad("RESULT finished, exit 1641 with reboot_required false", "RESULT", mut(RESULT_FINISHED, "/exit_code", 1641), "/reboot_required")
for st, base in (("failed", RESULT_FAILED), ("queued", RESULT_QUEUED), ("refused", RESULT_REFUSED), ("interrupted", RESULT_INTERRUPTED),
                 ("expired", mut(RESULT_QUEUED, "/state", "expired")), ("cancelled", mut(RESULT_QUEUED, "/state", "cancelled"))):
    bad("RESULT reboot_required with state " + st + " (N98: finished only)", "RESULT", mut(base, "/reboot_required", False), "/reboot_required")
bad("RESULT structured not an object (no wrapper rule beyond this, N91)", "RESULT", mut(RESULT_FINISHED, "/structured", [1]), "/structured")

# INVENTORY, LOGBATCH, HEALTH, STATUS
ok("INVENTORY full", "INVENTORY", INV_FULL)
ok("INVENTORY delta", "INVENTORY", INV_DELTA)
bad("INVENTORY delta without base_seq", "INVENTORY", mut(INV_DELTA, "/base_seq"), "/base_seq")
bad("INVENTORY full with base_seq", "INVENTORY", mut(INV_FULL, "/base_seq", 40), "/base_seq")
bad("INVENTORY delta whose base_seq isn't below seq", "INVENTORY", mut(INV_DELTA, "/base_seq", 42), "/base_seq")
bad("INVENTORY unknown section", "INVENTORY", mut(INV_FULL, "/sections/users", []), "/sections/users")
bad("INVENTORY repo manager outside the enum", "INVENTORY", mut(INV_FULL, "/sections/repos/0/manager", "pacman"), "/sections/repos/0/manager")
bad("INVENTORY repo without class", "INVENTORY", mut(INV_FULL, "/sections/repos/0/class"), "/sections/repos/0/class")
ok("INVENTORY repo without freshness_flags (Client 8.1 doesn't list it, N67)", "INVENTORY", mut(INV_FULL, "/sections/repos/0/freshness_flags"))
bad("INVENTORY reboot_pending.pending as a string", "INVENTORY", mut(INV_DELTA, "/sections/reboot_pending/pending", "yes"),
    "/sections/reboot_pending/pending")
bad("INVENTORY missing collected_at", "INVENTORY", mut(INV_FULL, "/collected_at"), "/collected_at")
ok("LOGBATCH valid", "LOGBATCH", LOGBATCH)
bad("LOGBATCH missing dropped_count", "LOGBATCH", mut(LOGBATCH, "/dropped_count"), "/dropped_count")
bad("LOGBATCH level as a journald number (N68: names)", "LOGBATCH", mut(LOGBATCH, "/entries/0/level", 4), "/entries/0/level")
bad("LOGBATCH level outside the enum", "LOGBATCH", mut(LOGBATCH, "/entries/0/level", "notice"), "/entries/0/level")
bad("LOGBATCH level in upper case", "LOGBATCH", mut(LOGBATCH, "/entries/0/level", "ERROR"), "/entries/0/level")
ok("LOGBATCH fields with 32 members, values of 1024 bytes", "LOGBATCH",
   mut(LOGBATCH, "/entries/1/fields", {"f%02d" % i: "\u00e9" * 512 for i in range(32)}))
bad("LOGBATCH fields with 33 members", "LOGBATCH", mut(LOGBATCH, "/entries/1/fields", {"f%02d" % i: "x" for i in range(33)}),
    "/entries/1/fields")
bad("LOGBATCH field value of 1025 bytes (513 two-byte characters)", "LOGBATCH", mut(LOGBATCH, "/entries/0/fields/_PID", "\u00e9" * 513),
    "/entries/0/fields/_PID")
bad("LOGBATCH field value an integer (string to string)", "LOGBATCH", mut(LOGBATCH, "/entries/0/fields/_PID", 812), "/entries/0/fields/_PID")
bad("LOGBATCH field name starting with a digit (N73)", "LOGBATCH", mut(LOGBATCH, "/entries/0/fields/1pid", "x"), "/entries/0/fields/1pid")
bad("LOGBATCH field name with a space", "LOGBATCH", mut(LOGBATCH, "/entries/0/fields/a b", "x"), "/entries/0/fields/a b")
bad("LOGBATCH field name empty", "LOGBATCH", mut(LOGBATCH, "/entries/0/fields/", "x"), "/entries/0/fields/")
bad("LOGBATCH field name 65 characters", "LOGBATCH", mut(LOGBATCH, "/entries/0/fields/" + "a" * 65, "x"), "/entries/0/fields/" + "a" * 65)
bad("LOGBATCH field name with a slash (pointer-escaped)", "LOGBATCH", mut(LOGBATCH, "/entries/0/fields/a~1b", "x"), "/entries/0/fields/a~1b")
ok("LOGBATCH field names _PID, SYSLOG.ID-x and 64 characters", "LOGBATCH",
   mut(LOGBATCH, "/entries/1/fields", {"_PID": "1", "SYSLOG.ID-x": "2", "a" * 64: "3"}))
bad("LOGBATCH fields not an object", "LOGBATCH", mut(LOGBATCH, "/entries/0/fields", []), "/entries/0/fields")
bad("LOGBATCH missing dropped (counters are required, N68)", "LOGBATCH", mut(LOGBATCH, "/dropped"), "/dropped")
bad("LOGBATCH dropped negative", "LOGBATCH", mut(LOGBATCH, "/dropped", -1), "/dropped")
bad("LOGBATCH dropped as a boolean", "LOGBATCH", mut(LOGBATCH, "/dropped", True), "/dropped")
bad("LOGBATCH entry without fields", "LOGBATCH", mut(LOGBATCH, "/entries/0/fields"), "/entries/0/fields")
bad("LOGBATCH cap_reached member (the cap note is dropped, N68)", "LOGBATCH", mut(LOGBATCH, "/cap_reached", True), "/cap_reached")
bad("LOGBATCH filter_set not a digest", "LOGBATCH", mut(LOGBATCH, "/filter_set", "logs-default"), "/filter_set")
ok("HEALTH valid", "HEALTH", HEALTH)
bad("HEALTH missing seq", "HEALTH", mut(HEALTH, "/seq"), "/seq")
bad("HEALTH missing time_sync", "HEALTH", mut(HEALTH, "/time_sync"), "/time_sync")
bad("HEALTH service without active", "HEALTH", mut(HEALTH, "/services/0/active"), "/services/0/active")
HEALTH_WIN = muts(HEALTH, ("/load", DEL), ("/cpu_percent", 37))
ok("HEALTH Windows sample with cpu_percent", "HEALTH", HEALTH_WIN)
ok("HEALTH cpu_percent 100 and no disks", "HEALTH", muts(HEALTH_WIN, ("/cpu_percent", 100), ("/disks", [])))
bad("HEALTH load as an integer (N69: object of three averages)", "HEALTH", mut(HEALTH, "/load", 12), "/load")
bad("HEALTH load without x100_15m", "HEALTH", mut(HEALTH, "/load/x100_15m"), "/load/x100_15m")
bad("HEALTH load average negative", "HEALTH", mut(HEALTH, "/load/x100_1m", -1), "/load/x100_1m")
bad("HEALTH load with an unknown member", "HEALTH", mut(HEALTH, "/load/x100_30m", 1), "/load/x100_30m")
bad("HEALTH both load and cpu_percent (exactly one)", "HEALTH", mut(HEALTH, "/cpu_percent", 5), "/cpu_percent")
bad("HEALTH neither load nor cpu_percent", "HEALTH", mut(HEALTH, "/load"), "/load")
bad("HEALTH cpu_percent 101", "HEALTH", mut(HEALTH_WIN, "/cpu_percent", 101), "/cpu_percent")
bad("HEALTH memory without available_bytes", "HEALTH", mut(HEALTH, "/memory/available_bytes"), "/memory/available_bytes")
bad("HEALTH memory available above total", "HEALTH", mut(HEALTH, "/memory/available_bytes", (8 << 30) + 1), "/memory/available_bytes")
ok("HEALTH memory available equal to total", "HEALTH", mut(HEALTH, "/memory/available_bytes", 8 << 30))
bad("HEALTH disks not an array", "HEALTH", mut(HEALTH, "/disks", {}), "/disks")
bad("HEALTH 65 disks", "HEALTH", mut(HEALTH, "/disks", [SAMPLE["disks"][0]] * 65), "/disks")
ok("HEALTH 64 disks", "HEALTH", mut(HEALTH, "/disks", [SAMPLE["disks"][0]] * 64))
bad("HEALTH disk with an empty mount", "HEALTH", mut(HEALTH, "/disks/0/mount", ""), "/disks/0/mount")
bad("HEALTH disk free above total", "HEALTH", mut(HEALTH, "/disks/0/free_bytes", (64 << 30) + 1), "/disks/0/free_bytes")
bad("HEALTH disk without total_bytes", "HEALTH", mut(HEALTH, "/disks/0/total_bytes"), "/disks/0/total_bytes")
ok("STATUS valid", "STATUS", STATUS)
bad("STATUS missing held", "STATUS", mut(STATUS, "/held"), "/held")
bad("STATUS held without revocation", "STATUS", mut(STATUS, "/held/revocation"), "/held/revocation")
bad("STATUS outbox.dead (N70: Common names it rejected)", "STATUS", mut(STATUS, "/outbox/dead", 0), "/outbox/dead")
bad("STATUS unknown warning code", "STATUS", mut(STATUS, "/warnings/0", "W_SOMETHING"), "/warnings/0")
ok("STATUS W_ISOLATION_UNAVAILABLE with software key storage and missing catalog items", "STATUS",
   muts(STATUS, ("/warnings", ["W_ISOLATION_UNAVAILABLE", "W_REPO_POLICY"]), ("/key_storage", "software"), ("/catalog_missing", 3),
        ("/isolation_reasons", ["egress_owner_check"])))
ISO = mut(STATUS, "/warnings", ["W_ISOLATION_UNAVAILABLE"])
for r in ("selinux_label", "run_separation", "root_profile", "hardlinks", "egress_owner_check"):
    ok("STATUS W_ISOLATION_UNAVAILABLE with isolation_reasons [" + r + "]", "STATUS", mut(ISO, "/isolation_reasons", [r]))
REASONS = ["cgroup_v2", "selinux_label", "filter_baseline", "ip_filter_deny", "ip_filter_allow", "unprivileged_write",
           "run_separation", "root_profile", "hardlinks", "unix_socket", "egress_owner_check",
           "firewall_executor", "firewall_mmp_ro", "s4u_logon", "pipe_owner"]
for r in REASONS:          # the five N72 codes have their own cases above
    if r not in ("selinux_label", "run_separation", "root_profile", "hardlinks", "egress_owner_check"):
        ok("STATUS isolation_reasons [" + r + "] (N90)", "STATUS", mut(ISO, "/isolation_reasons", [r]))
ok("STATUS only the mmp-ro firewall rule disabled (N90 test)", "STATUS",
   muts(STATUS, ("/warnings", ["W_ISOLATION_UNAVAILABLE"]), ("/isolation_ok", False), ("/isolation_reasons", ["firewall_mmp_ro"])))
ok("STATUS isolation_reasons with all 15 codes (N90: limit = number of codes)", "STATUS", mut(ISO, "/isolation_reasons", list(REASONS)))
bad("STATUS isolation_reasons with 16 entries", "STATUS", mut(ISO, "/isolation_reasons", REASONS + ["hardlinks"]), "/isolation_reasons")
bad("STATUS isolation_reasons with a code in another style (firewall-mmp-ro)", "STATUS",
    mut(ISO, "/isolation_reasons", ["firewall-mmp-ro"]), "/isolation_reasons/0")
bad("STATUS W_ISOLATION_UNAVAILABLE without isolation_reasons (N74)", "STATUS", ISO, "/isolation_reasons")
bad("STATUS isolation_reasons without the warning", "STATUS", mut(STATUS, "/isolation_reasons", ["hardlinks"]), "/isolation_reasons")
bad("STATUS isolation_reasons empty", "STATUS", mut(ISO, "/isolation_reasons", []), "/isolation_reasons")
bad("STATUS isolation_reasons with a duplicate", "STATUS", mut(ISO, "/isolation_reasons", ["hardlinks", "egress_owner_check", "hardlinks"]),
    "/isolation_reasons/2")
bad("STATUS isolation_reasons with owner_check_failed (the egress 403 reason, not the warning's)", "STATUS",
    mut(ISO, "/isolation_reasons", ["hardlinks", "owner_check_failed"]), "/isolation_reasons/1")
bad("STATUS isolation_reasons as a string", "STATUS", mut(ISO, "/isolation_reasons", "hardlinks"), "/isolation_reasons")
bad("STATUS old single member isolation_reason (unknown since N74)", "STATUS",
    muts(ISO, ("/isolation_reasons", ["hardlinks"]), ("/isolation_reason", "hardlinks")), "/isolation_reason")
# N145 (20 Nov): intake_rejected, JOBs refused at intake authentication, reported in STATUS (Client 5.3 step 1)
IR = {"digest": D("c"), "code": "E_SIG_JOB", "at": T0 - 60}
ok("STATUS intake_rejected with one entry (N145)", "STATUS", mut(STATUS, "/intake_rejected", [IR]))
ok("STATUS intake_rejected with 100 entries (N145 limit)", "STATUS",
   mut(STATUS, "/intake_rejected", [{"digest": "sha256:%064x" % i, "code": "E_ENVELOPE", "at": T0 - i} for i in range(100)]))
ok("STATUS intake_rejected, three codes (N145)", "STATUS", mut(STATUS, "/intake_rejected", [
    IR, {"digest": D("d"), "code": "E_INSTALLATION", "at": T0 - 5}, {"digest": D("e"), "code": "E_DEVICE", "at": T0}]))
bad("STATUS intake_rejected with 101 entries (N145)", "STATUS",
    mut(STATUS, "/intake_rejected", [{"digest": "sha256:%064x" % i, "code": "E_ENVELOPE", "at": T0} for i in range(101)]), "/intake_rejected")
bad("STATUS intake_rejected empty (absent when none, N145)", "STATUS", mut(STATUS, "/intake_rejected", []), "/intake_rejected")
bad("STATUS intake_rejected as an object", "STATUS", mut(STATUS, "/intake_rejected", IR), "/intake_rejected")
bad("STATUS intake_rejected digest uppercase", "STATUS", mut(STATUS, "/intake_rejected", [dict(IR, digest="sha256:" + "C" * 64)]),
    "/intake_rejected/0/digest")
bad("STATUS intake_rejected code not E_ (N145)", "STATUS", mut(STATUS, "/intake_rejected", [dict(IR, code="SIG_JOB")]), "/intake_rejected/0/code")
bad("STATUS intake_rejected code lowercase", "STATUS", mut(STATUS, "/intake_rejected", [dict(IR, code="E_sig_job")]), "/intake_rejected/0/code")
bad("STATUS intake_rejected at negative", "STATUS", mut(STATUS, "/intake_rejected", [dict(IR, at=-1)]), "/intake_rejected/0/at")
bad("STATUS intake_rejected missing at", "STATUS", mut(STATUS, "/intake_rejected", [{"digest": D("c"), "code": "E_SIG_JOB"}]),
    "/intake_rejected/0/at")
bad("STATUS intake_rejected with a job_id (never named for an unauthenticated job, N145)", "STATUS",
    mut(STATUS, "/intake_rejected", [dict(IR, job_id=U(5))]), "/intake_rejected/0/job_id")
bad("STATUS intake_rejected repeated digest (repeats removed, N145)", "STATUS",
    mut(STATUS, "/intake_rejected", [IR, dict(IR, code="E_ENVELOPE", at=T0)]), "/intake_rejected/1/digest")
bad("STATUS intake_rejected repeat after a schema-valid entry fails at the member, before key_storage", "STATUS",
    muts(STATUS, ("/intake_rejected", [IR, IR]), ("/key_storage", "hsm")), "/key_storage")
bad("STATUS missing catalog_missing", "STATUS", mut(STATUS, "/catalog_missing"), "/catalog_missing")
bad("STATUS catalog_missing negative", "STATUS", mut(STATUS, "/catalog_missing", -1), "/catalog_missing")
bad("STATUS missing key_storage", "STATUS", mut(STATUS, "/key_storage"), "/key_storage")
bad("STATUS key_storage outside the enum", "STATUS", mut(STATUS, "/key_storage", "hsm"), "/key_storage")
bad("STATUS executor key es256 with an ed25519 key id", "STATUS", mut(STATUS, "/executor_key/key_id", EKID(8)), "/executor_key/key_id")
bad("STATUS queued_jobs with more ids than count", "STATUS", mut(STATUS, "/queued_jobs/count", 1), "/queued_jobs/ids")
bad("STATUS queued_jobs fewer ids than count but not truncated", "STATUS", mut(STATUS, "/queued_jobs/count", 3), "/queued_jobs/truncated")
ok("STATUS queued_jobs 1,000 ids of 1,500, truncated", "STATUS",
   mut(STATUS, "/queued_jobs", {"count": 1500, "ids": [U(10000 + i) for i in range(1000)], "truncated": True}))
bad("STATUS queued_jobs 1,001 ids", "STATUS",
    mut(STATUS, "/queued_jobs", {"count": 1001, "ids": [U(10000 + i) for i in range(1001)], "truncated": False}), "/queued_jobs/ids")
bad("STATUS queued_jobs truncated with fewer than 1,000 ids", "STATUS",
    mut(STATUS, "/queued_jobs", {"count": 5, "ids": [U(100)], "truncated": True}), "/queued_jobs/truncated")

# ENROLL_PROOF (Common 10.1; security review of 0.15.0-alpha.1, finding #3): the executor binds its key to the CSR and token
EP = {"csr_spki_sha256": D("a"), "token_sha256": D("b")}
ok("ENROLL_PROOF valid", "ENROLL_PROOF", EP)
bad("ENROLL_PROOF missing csr_spki_sha256", "ENROLL_PROOF", mut(EP, "/csr_spki_sha256"), "/csr_spki_sha256")
bad("ENROLL_PROOF missing token_sha256", "ENROLL_PROOF", mut(EP, "/token_sha256"), "/token_sha256")
bad("ENROLL_PROOF token_sha256 upper-case hex", "ENROLL_PROOF", mut(EP, "/token_sha256", "sha256:" + "B" * 64), "/token_sha256")
bad("ENROLL_PROOF csr_spki_sha256 without prefix", "ENROLL_PROOF", mut(EP, "/csr_spki_sha256", "a" * 64), "/csr_spki_sha256")
bad("ENROLL_PROOF unknown member (no executor key or hostname in the proof)", "ENROLL_PROOF", mut(EP, "/hostname", "h"), "/hostname")
bad("ENROLL_PROOF not an object", "ENROLL_PROOF", [EP], "")

# built-in structured results (5.14)
ok("structured health.collect valid", "structured/health.collect", SAMPLE)
bad("structured health.collect with both load and cpu_percent", "structured/health.collect", dict(SAMPLE, cpu_percent=1), "/cpu_percent")
bad("structured health.collect disk free above total", "structured/health.collect", mut(SAMPLE, "/disks/0/free_bytes", (64 << 30) + 1),
    "/disks/0/free_bytes")
bad("structured health.collect with device_id (that's the HEALTH envelope)", "structured/health.collect", dict(SAMPLE, device_id=U(1)),
    "/device_id")
ok("structured service.status valid (Linux, Windows, missing)", "structured/service.status", SVC)
bad("structured service.status missing service with state stopped", "structured/service.status",
    mut(SVC, "/services/2/state", "stopped"), "/services/2/state")
bad("structured service.status state outside the enum", "structured/service.status", mut(SVC, "/services/0/state", "active"),
    "/services/0/state")
bad("structured service.status start_type outside the enum", "structured/service.status", mut(SVC, "/services/1/start_type", "boot"),
    "/services/1/start_type")
bad("structured service.status no services", "structured/service.status", mut(SVC, "/services", []), "/services")
bad("structured service.status 51 services", "structured/service.status", mut(SVC, "/services", [SVC["services"][0]] * 51), "/services")
bad("structured service.status name with a slash", "structured/service.status", mut(SVC, "/services/0/name", "../x"), "/services/0/name")
bad("structured service.status without exists", "structured/service.status", mut(SVC, "/services/0/exists"), "/services/0/exists")
ok("structured system.reboot valid", "structured/system.reboot", REBOOT)
bad("structured system.reboot without boot_before", "structured/system.reboot", mut(REBOOT, "/boot_before"), "/boot_before")
# N224: an optional reason on a failed reboot, then no boot_after and no post_reboot_services
REBOOT_FAILED = {"boot_before": BOOT, "requested_at": T0 + 60, "reason": "not_rebooted"}
ok("N224 structured system.reboot not_rebooted", "structured/system.reboot", REBOOT_FAILED)
ok("N224 structured system.reboot refused_by_os", "structured/system.reboot", mut(REBOOT_FAILED, "/reason", "refused_by_os"))
bad("N224 structured system.reboot reason outside the enum", "structured/system.reboot", mut(REBOOT_FAILED, "/reason", "timeout"), "/reason")
bad("N224 structured system.reboot reason with boot_after", "structured/system.reboot", mut(REBOOT, "/reason", "not_rebooted"), "/boot_after")
bad("N224 structured system.reboot reason with post_reboot_services", "structured/system.reboot",
    mut(REBOOT_FAILED, "/post_reboot_services", []), "/post_reboot_services")
bad("N224 structured system.reboot without reason and without boot_after", "structured/system.reboot",
    mut(REBOOT, "/boot_after"), "/boot_after")
bad("N224 structured system.reboot without reason and without post_reboot_services", "structured/system.reboot",
    mut(REBOOT, "/post_reboot_services"), "/post_reboot_services")
bad("N224 structured system.reboot reason without requested_at", "structured/system.reboot", mut(REBOOT_FAILED, "/requested_at"), "/requested_at")
ok("structured winget.upgrade valid", "structured/winget.upgrade", WINGET_RES)
bad("structured winget.upgrade installer_type msix", "structured/winget.upgrade", mut(WINGET_RES, "/installer_type", "msix"), "/installer_type")

# wua.scan / wua.install (v2.26 N113+): valid results built from PoC-WinUpdate output, one invalid case per rule
SCAN_2016 = {"source_used": "wu", "source_endpoint": None, "held_back": {"deferral_active": False}, "truncated": False, "updates": [      # Result6, Server 2016, 11 Nov
    {"update_id": "563d1041-2048-4977-aadc-614237e30adb", "kb": "KB5131291", "severity": "Critical", "size": 0, "reboot": "may",
     "title": "2026-11 Cumulative Update for Windows Server 2016 for x64-based Systems (KB5131291)", "categories": ["Security Updates", "Windows Server 2016"]},
    {"update_id": "10d139d8-ce5a-4ba0-a1d7-23f709fc9676", "kb": "KB5131083", "severity": "Critical", "size": 0, "reboot": "never",
     "title": "2026-11 Servicing Stack Update for Windows Server 2016 for x64-based Systems (KB5131083)", "categories": ["Security Updates", "Windows Server 2016"]},
    {"update_id": "bd34d991-e127-4e99-87b9-4804e33dd1d9", "kb": "KB2267602", "severity": None, "size": 0, "reboot": "never",
     "title": "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.463.156.0) - Current Channel (Broad)",
     "categories": ["Definition Updates", "Microsoft Defender Antivirus"]},
    {"update_id": "08488e39-fb0d-47ab-b89c-35ee834dade7", "kb": "KB890830", "severity": None, "size": 0, "reboot": "may",
     "title": "Windows Malicious Software Removal Tool x64 - v5.147 (KB890830)",
     "categories": ["EU Browser Choice Update-For Europe Only", "Update Rollups", "Windows Server 2016"]}]}
SCAN_WSUS = {"source_used": "wsus", "source_endpoint": "http://wsus01.example.test:8530", "held_back": {"deferral_active": False}, "truncated": False, "updates": [      # Result9-WSUS, Windows 10 (Swedish)
    {"update_id": "fdfe53df-d0ba-4a0f-af6c-85f4d40476fd", "kb": "KB5128925", "severity": "Important", "size": 0, "reboot": "may",
     "title": "2026-10 Kumulativ uppdatering f\u00f6r .NET Framework 3.5, 4.8 och 4.8.1 f\u00f6r Windows 10 Version 22H2 f\u00f6r x64 (KB5128925)",
     "categories": ["Security Updates", "Windows 10, version 1903 and later"]},
    {"update_id": "e36b8691-b8f3-48ca-9fd8-8a53d87cc8dc", "kb": "KB5027937", "severity": None, "size": 0, "reboot": "may",
     "title": "Microsoft .NET Framework 4.8.1 Language Packs f\u00f6r Windows 10 Version 22H2 f\u00f6r x64 (KB5027937)",
     "categories": ["Feature Packs", "Windows 10, version 1903 and later"]}]}
SCAN_HELD = {"source_used": "wufb-mdm", "source_endpoint": None, "updates": [], "truncated": False,                                       # Intune deferral hid the CU (U13)
             "held_back": {"quality_deferral_days": 2, "feature_deferral_days": 2, "deferral_active": True}}
INST_2016 = {"source_used": "wu", "source_endpoint": None, "counts": {"failed": 0, "installed": 2, "not_applicable": 0, "staged_by_os": 0}, "reboot_required": True, "truncated": False, "updates": [                       # Result6, Server 2016
    {"kb": "KB5131291", "update_id": "563d1041-2048-4977-aadc-614237e30adb", "result": "installed"},
    {"kb": "KB5131083", "update_id": "10d139d8-ce5a-4ba0-a1d7-23f709fc9676", "result": "installed"}]}
INST_W11_FAIL = {"source_used": "mu", "source_endpoint": None, "counts": {"failed": 1, "installed": 0, "not_applicable": 0, "staged_by_os": 0}, "reboot_required": False, "truncated": False, "updates": [                  # Result5, Windows 11 (U16)
    {"kb": "KB5132061", "update_id": "6a784757-f861-4592-8657-627f630f6d2f", "result": "failed", "hresult": "0x80246007", "reason": "download_failed"}]}
INST_STAGED = {"source_used": "wufb-mdm", "source_endpoint": None, "counts": {"failed": 0, "installed": 0, "not_applicable": 0, "staged_by_os": 1}, "reboot_required": True, "truncated": False, "updates": [               # DD-GRUMPY1, Intune had installed it (U14)
    {"kb": "KB5132061", "update_id": "6a784757-f861-4592-8657-627f630f6d2f", "result": "staged_by_os", "installed_by": "MoUpdateOrchestrator"}]}
INST_RACE = {"source_used": "wu", "source_endpoint": None, "counts": {"failed": 0, "installed": 0, "not_applicable": 1, "staged_by_os": 0}, "reboot_required": False, "truncated": False, "updates": [                      # Server 2016, orchestrator race (U2)
    {"kb": "KB2267602", "update_id": "bd34d991-e127-4e99-87b9-4804e33dd1d9", "result": "not_applicable", "installed_by": "UpdateOrchestrator"}]}
INST_BUSY = {"source_used": "wu", "source_endpoint": None, "counts": {"failed": 1, "installed": 0, "not_applicable": 0, "staged_by_os": 0}, "reboot_required": False, "truncated": False, "updates": [                      # Server 2019, installer busy (U12)
    {"kb": "KB5131085", "update_id": "5c868be6-e733-45f7-865c-9001d62a5515", "result": "failed", "hresult": "0x80240016", "reason": "installer_busy"}]}
SC, SI = "structured/wua.scan", "structured/wua.install"
ok("wua.scan Server 2016, Windows Update (PoC Result6)", SC, SCAN_2016)
ok("wua.scan Windows 10 via WSUS, Swedish titles (PoC Result9)", SC, SCAN_WSUS)
ok("wua.scan Intune deferral hides the update: empty list, held_back (U13)", SC, SCAN_HELD)
ok("wua.scan paused until a time", SC, mut(SCAN_HELD, "/held_back", {"paused_until": 1764000000, "deferral_active": True}))
ok("wua.scan update without a KB (kb null)", SC, mut(SCAN_2016, "/updates/0/kb", None))
ok("wua.scan update with no categories and a known size", SC, muts(SCAN_2016, ("/updates/0/categories", []), ("/updates/0/size", 734003200)))
ok("wua.install Server 2016, two installed, reboot required (PoC Result6)", SI, INST_2016)
ok("wua.install Windows 11 download failed (PoC Result5)", SI, INST_W11_FAIL)
ok("wua.install staged by the OS (U14)", SI, INST_STAGED)
ok("wua.install not applicable after an orchestrator race (U2)", SI, INST_RACE)
ok("wua.install not applicable without installed_by", SI, mut(INST_RACE, "/updates/0/installed_by"))
ok("wua.install installer busy (U12)", SI, INST_BUSY)
ok("wua.install failed with neither hresult nor reason", SI, muts(INST_BUSY, ("/updates/0/hresult", DEL), ("/updates/0/reason", DEL)))
ok("wua.install no updates", SI, muts(INST_2016, ("/updates", []), ("/counts/installed", 0)))
bad("wua.scan missing source_used", SC, mut(SCAN_2016, "/source_used"), "/source_used")
bad("wua.scan source_used the settings value (respect)", SC, mut(SCAN_2016, "/source_used", "respect"), "/source_used")
bad("wua.scan missing held_back", SC, mut(SCAN_2016, "/held_back"), "/held_back")
bad("wua.scan held_back without deferral_active", SC, mut(SCAN_HELD, "/held_back/deferral_active"), "/held_back/deferral_active")
bad("wua.scan quality_deferral_days 366", SC, mut(SCAN_HELD, "/held_back/quality_deferral_days", 366), "/held_back/quality_deferral_days")
bad("wua.scan update_id upper case", SC, mut(SCAN_2016, "/updates/0/update_id", "563D1041-2048-4977-AADC-614237E30ADB"), "/updates/0/update_id")
bad("wua.scan update_id with a revision (N113)", SC, mut(SCAN_2016, "/updates/0/update_id", "563d1041-2048-4977-aadc-614237e30adb.200"), "/updates/0/update_id")
bad("wua.scan duplicate update_id", SC, mut(SCAN_2016, "/updates/1/update_id", "563d1041-2048-4977-aadc-614237e30adb"), "/updates/1/update_id")
bad("wua.scan kb as WUA's list (PoC form)", SC, mut(SCAN_2016, "/updates/0/kb", ["KB5131291"]), "/updates/0/kb")
bad("wua.scan kb digits only", SC, mut(SCAN_2016, "/updates/0/kb", "5131291"), "/updates/0/kb")
bad("wua.scan kb with 5 digits", SC, mut(SCAN_2016, "/updates/0/kb", "KB12345"), "/updates/0/kb")
bad("wua.scan empty title", SC, mut(SCAN_2016, "/updates/0/title", ""), "/updates/0/title")
bad("wua.scan title 201 characters", SC, mut(SCAN_2016, "/updates/0/title", "x" * 201), "/updates/0/title")
ok("wua.scan title 200 characters", SC, mut(SCAN_2016, "/updates/0/title", "x" * 200))
bad("wua.scan title with a control character", SC, mut(SCAN_2016, "/updates/0/title", "a\tb"), "/updates/0/title")
bad("wua.scan 7 categories", SC, mut(SCAN_2016, "/updates/0/categories", ["c%d" % i for i in range(7)]), "/updates/0/categories")
bad("wua.scan category 65 characters", SC, mut(SCAN_2016, "/updates/0/categories/0", "c" * 65), "/updates/0/categories/0")
bad("wua.scan duplicate category", SC, mut(SCAN_2016, "/updates/0/categories/1", "Security Updates"), "/updates/0/categories/1")
bad("wua.scan severity Unspecified (N116)", SC, mut(SCAN_2016, "/updates/0/severity", "Unspecified"), "/updates/0/severity")
bad("wua.scan severity empty string instead of null", SC, mut(SCAN_2016, "/updates/2/severity", ""), "/updates/2/severity")
bad("wua.scan severity missing (null must be explicit)", SC, mut(SCAN_2016, "/updates/2/severity"), "/updates/2/severity")
bad("wua.scan size negative", SC, mut(SCAN_2016, "/updates/0/size", -1), "/updates/0/size")
bad("wua.scan reboot as WUA's number", SC, mut(SCAN_2016, "/updates/0/reboot", 2), "/updates/0/reboot")
bad("wua.scan reboot as a boolean", SC, mut(SCAN_2016, "/updates/0/reboot", True), "/updates/0/reboot")
bad("wua.scan PoC member max_size", SC, mut(SCAN_2016, "/updates/0/max_size", 0), "/updates/0/max_size")
bad("wua.scan 101 updates", SC, mut(SCAN_HELD, "/updates", [dict(SCAN_2016["updates"][0], update_id="%08x-0000-4000-8000-000000000000" % i)
                                                             for i in range(101)]), "/updates")
bad("wua.scan reboot outside the enum (can_request)", SC, mut(SCAN_2016, "/updates/0/reboot", "can_request"), "/updates/0/reboot")
bad("wua.scan feature_deferral_days 366", SC, mut(SCAN_HELD, "/held_back/feature_deferral_days", 366), "/held_back/feature_deferral_days")
bad("wua.install missing source_used", SI, mut(INST_2016, "/source_used"), "/source_used")
FULL = [dict(SCAN_2016["updates"][0], update_id="%08x-0000-4000-8000-000000000000" % i) for i in range(100)]
ok("wua.scan 100 updates, truncated (N121)", SC, muts(SCAN_HELD, ("/updates", FULL), ("/truncated", True)))
ok("wua.scan 100 updates, not truncated", SC, mut(SCAN_HELD, "/updates", FULL))
bad("wua.scan missing truncated (N121)", SC, mut(SCAN_2016, "/truncated"), "/truncated")
bad("wua.scan truncated as a string", SC, mut(SCAN_2016, "/truncated", "false"), "/truncated")
bad("wua.scan truncated with fewer than 100 updates", SC, mut(SCAN_2016, "/truncated", True), "/truncated")
ok("wua.scan failed by timeout: reason, no updates (N126)", SC, mut(SCAN_HELD, "/reason", "timeout"))
ok("wua.scan failed, update server unavailable (U23)", SC, muts(SCAN_HELD, ("/reason", "update_server_unavailable"), ("/held_back", {"deferral_active": False}),
                                                                ("/source_used", "wsus"), ("/source_endpoint", "http://wsus01.example.test:8530")))
ok("RESULT failed carrying a failed scan's structured (N126 option a: no RESULT change)", "RESULT",
   muts(RESULT_FAILED, ("/refusal_code", DEL), ("/structured", mut(SCAN_HELD, "/reason", "update_server_unavailable"))))
bad("wua.scan reason with updates", SC, mut(SCAN_2016, "/reason", "timeout"), "/updates")
bad("wua.scan reason outside the enum (installer_busy is an install reason)", SC, mut(SCAN_HELD, "/reason", "installer_busy"), "/reason")
bad("wua.scan reason with a truncated empty list: truncated first", SC, muts(SCAN_HELD, ("/reason", "timeout"), ("/truncated", True)), "/truncated")
ok("wua.install 100 results, truncated", SI, muts(INST_2016, ("/updates", [{"kb": "KB5131291", "update_id": u["update_id"], "result": "installed"}
                                                                       for u in FULL]), ("/truncated", True), ("/counts/installed", 101)))
bad("wua.install missing truncated", SI, mut(INST_2016, "/truncated"), "/truncated")
bad("wua.install truncated with 2 results", SI, mut(INST_2016, "/truncated", True), "/truncated")
bad("wua.install result-level reason with updates (N127)", SI, mut(INST_W11_FAIL, "/reason", "timeout"), "/updates")
INST_NOSEL = {"source_used": "wsus", "source_endpoint": "http://wsus01.example.test:8530", "counts": {"failed": 0, "installed": 0, "not_applicable": 0, "staged_by_os": 0}, "reboot_required": False, "truncated": False, "updates": [], "reason": "update_server_unavailable"}
ok("wua.install failed before any update was selected: reason, no updates (N127)", SI, INST_NOSEL)
ok("wua.install rescan timed out", SI, mut(INST_NOSEL, "/reason", "timeout"))
bad("wua.install reason with reboot_required true (nothing was installed)", SI, mut(INST_NOSEL, "/reboot_required", True), "/reboot_required")
bad("wua.install reason with truncated true", SI, mut(INST_NOSEL, "/truncated", True), "/truncated")
bad("wua.install reason outside the enum (installer_busy is per update)", SI, mut(INST_NOSEL, "/reason", "installer_busy"), "/reason")

# N130 counts over all selected updates; N131 the signed WSUS endpoint
WS = "http://wsus01.example.test:8530"
ok("N131 wsus scan with its endpoint (PoC Result9: WUServer http://WSUS01.Example.Test:8530, normalized)", SC, SCAN_WSUS)
ok("N133 wsus scan with endpoint null (WUServer unreadable or not normalizable)", SC, mut(SCAN_WSUS, "/source_endpoint", None))
bad("N131 source_endpoint missing", SC, mut(SCAN_2016, "/source_endpoint"), "/source_endpoint")
bad("N131 an endpoint with source_used wu", SC, mut(SCAN_2016, "/source_endpoint", WS), "/source_endpoint")
bad("N131 endpoint not normalized (upper-case host)", SC, mut(SCAN_WSUS, "/source_endpoint", "http://WSUS01.Example.Test:8530"), "/source_endpoint")
bad("N131 endpoint with a trailing slash", SC, mut(SCAN_WSUS, "/source_endpoint", WS + "/"), "/source_endpoint")
bad("N131 endpoint with a path ending in a slash", SC, mut(SCAN_WSUS, "/source_endpoint", WS + "/wsus/"), "/source_endpoint")
bad("N131 endpoint with a query", SC, mut(SCAN_WSUS, "/source_endpoint", WS + "/x?y=1"), "/source_endpoint")
bad("N131 endpoint with userinfo", SC, mut(SCAN_WSUS, "/source_endpoint", "http://u@wsus01.example.test:8530"), "/source_endpoint")
bad("N131 endpoint ftp", SC, mut(SCAN_WSUS, "/source_endpoint", "ftp://wsus01.example.test"), "/source_endpoint")
ok("N131 endpoint https with a path", SC, mut(SCAN_WSUS, "/source_endpoint", "https://wsus.corp.example:8531/wsus"))
ok("N131 endpoint exactly 512 characters", SC, mut(SCAN_WSUS, "/source_endpoint", "http://" + "w" * 505))
bad("N131 endpoint 513 characters", SC, mut(SCAN_WSUS, "/source_endpoint", "http://" + "w" * 506), "/source_endpoint")
ok("N131 wsus install failed before selection, with its endpoint", SI, INST_NOSEL)
ok("N133 wsus install with endpoint null", SI, mut(INST_NOSEL, "/source_endpoint", None))
bad("N133 an endpoint with source_used mu (install)", SI, mut(INST_W11_FAIL, "/source_endpoint", WS), "/source_endpoint")
I100 = [{"kb": "KB5131291", "update_id": u["update_id"], "result": "installed"} for u in FULL]
STAGED_BEYOND = muts(INST_2016, ("/updates", I100), ("/truncated", True), ("/reboot_required", False),
                     ("/counts", {"failed": 0, "installed": 100, "not_applicable": 0, "staged_by_os": 1}))
bad("N132 the only staged update beyond the 100 shown rows, reboot_required false", SI, STAGED_BEYOND, "/reboot_required")
ok("N132 the same with reboot_required true", SI, mut(STAGED_BEYOND, "/reboot_required", True))
bad("N130 counts missing", SI, mut(INST_2016, "/counts"), "/counts")
bad("N130 counts without staged_by_os", SI, mut(INST_2016, "/counts/staged_by_os"), "/counts/staged_by_os")
bad("N130 count negative", SI, mut(INST_2016, "/counts/failed", -1), "/counts/failed")

bad("N130 not truncated: rows must equal counts (installed 2 rows, count 3)", SI, mut(INST_2016, "/counts/installed", 3), "/counts/installed")
bad("N130 rows above the count", SI, mut(INST_2016, "/counts/installed", 1), "/counts/installed")
bad("N130 a count for a result with no rows (failed 1)", SI, mut(INST_2016, "/counts/failed", 1), "/counts/failed")
bad("N130 with a reason every count is 0", SI, mut(INST_NOSEL, "/counts/failed", 1), "/counts/failed")
F100 = [{"kb": "KB5131291", "update_id": u["update_id"], "result": "failed", "hresult": "0x80246007"} for u in FULL]
ok("N130 101 failures truncated to 100 rows (T139)", SI, muts(INST_2016, ("/updates", F100), ("/truncated", True),
                                                             ("/counts", {"failed": 101, "installed": 0, "not_applicable": 0, "staged_by_os": 0}),
                                                             ("/reboot_required", False)))
bad("N130 truncated with rows over the count", SI, muts(INST_2016, ("/updates", F100), ("/truncated", True), ("/reboot_required", False),
                                                       ("/counts", {"failed": 99, "installed": 2, "not_applicable": 0, "staged_by_os": 0})),
    "/counts/failed")
bad("N130 truncated but only 100 selected", SI, muts(INST_2016, ("/updates", F100), ("/truncated", True), ("/reboot_required", False),
                                                    ("/counts", {"failed": 100, "installed": 0, "not_applicable": 0, "staged_by_os": 0})),
    "/truncated")
bad("N130 count over 10000 (truncated, so only the bound refuses it)", SI, muts(INST_2016, ("/updates", F100), ("/truncated", True), ("/reboot_required", False),
    ("/counts", {"failed": 101, "installed": 10001, "not_applicable": 0, "staged_by_os": 0})), "/counts/installed")
ok("N130 truncated, counts above rows in other kinds", SI, muts(INST_2016, ("/updates", F100), ("/truncated", True), ("/reboot_required", False),
                                                               ("/counts", {"failed": 100, "installed": 7, "not_applicable": 3, "staged_by_os": 0})))
_IWORST = {"source_used": "wsus", "source_endpoint": "http://" + "w" * 505, "reboot_required": True, "truncated": True,
           "counts": {"failed": 10000, "installed": 10000, "not_applicable": 10000, "staged_by_os": 10000},
           "updates": [{"kb": "KB12345678", "update_id": "%08x-0000-4000-8000-000000000000" % i, "result": "not_applicable",
                        "installed_by": "\U0001F600" * 128} for i in range(100)]}
assert schemas.validate(SI, _IWORST) == {"code": "", "path": ""}, schemas.validate(SI, _IWORST)
assert ref.jcs_len(_IWORST) < 256 * 1024, ref.jcs_len(_IWORST)

# N138, N139: source_used null = the source wasn't established for the whole run; any state, endpoint null
SCAN_NOSRC = muts(SCAN_HELD, ("/reason", "timeout"), ("/source_used", None), ("/source_endpoint", None))
INST_NOSRC = muts(INST_NOSEL, ("/source_used", None), ("/source_endpoint", None), ("/reason", "timeout"))
SCAN_NOSRC_OK = muts(SCAN_2016, ("/source_used", None), ("/source_endpoint", None))
ok("N139 scan with updates, source kind changed during the run: null/null", SC, SCAN_NOSRC_OK)
ok("N138 scan source unknown (helper killed before reporting): null/null with timeout", SC, SCAN_NOSRC)
ok("N139 scan null/null with update_server_unavailable", SC, mut(SCAN_NOSRC, "/reason", "update_server_unavailable"))
ok("N138 install source unknown: null/null with timeout", SI, INST_NOSRC)
ok("N139 install null/null with update_server_unavailable", SI, mut(INST_NOSRC, "/reason", "update_server_unavailable"))
ok("N139 install with results, null/null", SI, muts(INST_2016, ("/source_used", None), ("/source_endpoint", None)))
bad("N138 scan null source with a URL", SC, mut(SCAN_NOSRC, "/source_endpoint", WS), "/source_endpoint")
bad("N139 scan with updates, null source with a URL", SC, mut(SCAN_NOSRC_OK, "/source_endpoint", WS), "/source_endpoint")
bad("N138 install null source with a URL", SI, mut(INST_NOSRC, "/source_endpoint", WS), "/source_endpoint")
bad("N138 source_used outside the enum is still refused", SC, mut(SCAN_NOSRC, "/source_used", "unknown"), "/source_used")
ok("N138 wsus with a null endpoint and no reason still accepted (R230)", SC, mut(SCAN_WSUS, "/source_endpoint", None))

# N129: schema.BuiltinResult(action, RESULT) after the RESULT schema and Structured; type "builtin/<action>"
RF = muts(RESULT_FAILED, ("/refusal_code", DEL), ("/output_error", DEL))
def FIN(st, reboot): return muts(RESULT_FINISHED, ("/structured", st), ("/reboot_required", reboot))
def FAIL(st): return mut(RF, "/structured", st)
BS, BI = "builtin/wua.scan", "builtin/wua.install"
SCAN_FAILED = mut(SCAN_HELD, "/reason", "timeout")
ok("N129 finished scan with updates", BS, FIN(SCAN_2016, False))
bad("N129 finished scan with reason timeout and no updates", BS, FIN(SCAN_FAILED, False), "/structured/reason")
ok("N129 failed scan carrying its reason", BS, FAIL(SCAN_FAILED))
bad("N129 failed scan with structured but no reason", BS, FAIL(SCAN_HELD), "/structured/reason")
ok("N129 failed scan without structured (structured_error)", BS, mut(RF, "/structured_error", "schema"))
bad("N129 interrupted scan with a reason", BS, mut(muts(RESULT_FINISHED, ("/state", "interrupted"), ("/reboot_required", DEL)), "/structured", SCAN_FAILED),
    "/structured/reason")
ok("N129 finished install, reboot_required true in both", BI, FIN(INST_2016, True))
ok("N129 finished install with a failed update, reboot_required false in both", BI, FIN(INST_W11_FAIL, False))
bad("N129 R224: RESULT reboot_required false, structured true", BI, FIN(INST_2016, False), "/reboot_required")
bad("N129 R224: RESULT reboot_required true, structured false", BI, FIN(INST_RACE, True), "/reboot_required")
ok("N138 failed scan RESULT with source unknown (timeout)", BS, FAIL(SCAN_NOSRC))
ok("N139 failed scan RESULT, null/null, update_server_unavailable", BS, FAIL(mut(SCAN_NOSRC, "/reason", "update_server_unavailable")))
ok("N139 finished scan RESULT with updates, null/null", BS, FIN(SCAN_NOSRC_OK, False))
bad("N129 still: finished scan RESULT with a reason (null/null too)", BS, FIN(SCAN_NOSRC, False), "/structured/reason")
ok("N138 failed install RESULT with source unknown (timeout)", BI, FAIL(INST_NOSRC))
ok("N139 finished install RESULT with results, null/null", BI, FIN(muts(INST_2016, ("/source_used", None), ("/source_endpoint", None)), True))
ok("N132 staged beyond the rows: both flags true", BI, FIN(mut(STAGED_BEYOND, "/reboot_required", True), True))
bad("N129 finished install with a result-level reason", BI, FIN(INST_NOSEL, False), "/structured/reason")
bad("N129 mismatch and reason: /reboot_required first (JCS order)", BI, FIN(mut(INST_NOSEL, "/updates", []), True), "/reboot_required")
ok("N129 failed install carrying its reason", BI, FAIL(INST_NOSEL))
bad("N129 failed install with per-update results but no reason", BI, FAIL(INST_W11_FAIL), "/structured/reason")
ok("N129 other built-ins pass (winget.upgrade)", "builtin/winget.upgrade", FIN(WINGET_RES, False))
BR = "builtin/system.reboot"
ok("N224 finished reboot without a reason", BR, FIN(REBOOT, False))
bad("N224 finished reboot with a reason", BR, FIN(REBOOT_FAILED, False), "/structured/reason")
ok("N224 failed reboot carrying its reason", BR, FAIL(REBOOT_FAILED))
ok("N224 failed reboot refused by the OS", BR, FAIL(mut(REBOOT_FAILED, "/reason", "refused_by_os")))
bad("N224 failed reboot with structured but no reason", BR, FAIL(REBOOT), "/structured/reason")
ok("N224 failed reboot without structured", BR, mut(RF, "/structured_error", "schema"))
ok("N129 a failed winget.upgrade with structured passes (no reason rule outside wua.*)", "builtin/winget.upgrade", FAIL(mut(WINGET_RES, "/exit_code", 1)))
# slice 9b (N268): pkg.list_updates / pkg.upgrade results (LLD Client 8.4)
PL, PU = "structured/pkg.list_updates", "structured/pkg.upgrade"
PKG_LIST = {"manager": "apt", "updates": [{"name": "openssl", "from": "3.0.13-0ubuntu3.5", "to": "3.0.13-0ubuntu3.6", "security": True},
                                          {"name": "linux-image-6.8.0-90-generic", "to": "6.8.0-90.91", "security": False}],
            "security_known": True, "truncated": False, "repos_refused": [], "learned_hosts": ["http://mirror.example.net"]}
PKG_UP = {"manager": "dnf", "scope": "security", "installed": [{"name": "openssl-libs", "from": "1:3.2.2-6.el9_5", "to": "1:3.2.2-6.el9_5.1"}],
          "failed": [], "truncated": False, "reboot_required": False, "audit": {"interrupted": False, "repaired": False},
          "repos_refused": [{"id": "baseos", "reason": "stale"}], "learned_hosts": []}
PKG_LOCKED = muts(PKG_UP, ("/installed", []), ("/reason", "package_manager_locked"))
ok("slice 9b pkg.list_updates valid (a new package has no from)", PL, PKG_LIST)
ok("slice 9b pkg.list_updates failed refresh, no updates", PL, muts(PKG_LIST, ("/updates", []), ("/reason", "refresh_failed")))
bad("slice 9b pkg.list_updates reason with updates", PL, mut(PKG_LIST, "/reason", "refresh_failed"), "/updates")
bad("slice 9b pkg.list_updates reason outside the enum", PL, muts(PKG_LIST, ("/updates", []), ("/reason", "timeout")), "/reason")
bad("slice 9b pkg.list_updates package name with a space", PL, mut(PKG_LIST, "/updates/0/name", "open ssl"), "/updates/0/name")
bad("slice 9b pkg.list_updates upper-case package name", PL, mut(PKG_LIST, "/updates/0/name", "OpenSSL"), "/updates/0/name")
bad("slice 9b pkg.list_updates without to", PL, mut(PKG_LIST, "/updates/0/to"), "/updates/0/to")
bad("slice 9b pkg.list_updates without security_known", PL, mut(PKG_LIST, "/security_known"), "/security_known")
bad("slice 9b pkg.list_updates 501 updates", PL, mut(PKG_LIST, "/updates", [PKG_LIST["updates"][0]] * 501), "/updates")
bad("slice 9b pkg.list_updates learned host with a path", PL, mut(PKG_LIST, "/learned_hosts/0", "http://mirror.example.net/x"), "/learned_hosts/0")
ok("slice 9b pkg.upgrade valid (epoch in the version)", PU, PKG_UP)
ok("slice 9b pkg.upgrade locked, nothing installed", PU, PKG_LOCKED)
bad("slice 9b pkg.upgrade reason with installed packages", PU, mut(PKG_UP, "/reason", "upgrade_failed"), "/installed")
bad("slice 9b pkg.upgrade scope outside the enum", PU, mut(PKG_UP, "/scope", "kernel"), "/scope")
ok("slice 9b pkg.upgrade apt source with check-valid-until=no refused (N271)", PU, muts(PKG_UP, ("/repos_refused/0/reason", "valid_until_off"), ("/installed", []), ("/failed", []), ("/reason", "repo_stale")))
bad("slice 9b pkg.upgrade repo refused for another reason", PU, mut(PKG_UP, "/repos_refused/0/reason", "old"), "/repos_refused/0/reason")
bad("slice 9b pkg.upgrade without audit", PU, mut(PKG_UP, "/audit"), "/audit")
bad("slice 9b pkg.upgrade 251 installed", PU, mut(PKG_UP, "/installed", [PKG_UP["installed"][0]] * 251), "/installed")
bad("slice 9b pkg.upgrade version with a space", PU, mut(PKG_UP, "/installed/0/to", "1.0 beta"), "/installed/0/to")
BPU, BPL = "builtin/pkg.upgrade", "builtin/pkg.list_updates"
ok("slice 9b finished pkg.upgrade, reboot_required false in both", BPU, FIN(PKG_UP, False))
bad("slice 9b finished pkg.upgrade, RESULT reboot_required true, structured false", BPU, FIN(PKG_UP, True), "/reboot_required")
ok("slice 9b failed pkg.upgrade carrying its reason", BPU, FAIL(PKG_LOCKED))
bad("slice 9b failed pkg.upgrade with structured but no reason", BPU, FAIL(PKG_UP), "/structured/reason")
bad("slice 9b finished pkg.list_updates with a reason", BPL, FIN(muts(PKG_LIST, ("/updates", []), ("/reason", "list_failed")), False), "/structured/reason")
ok("slice 9b finished pkg.list_updates", BPL, FIN(PKG_LIST, False))
bad("wua.install missing reboot_required", SI, mut(INST_2016, "/reboot_required"), "/reboot_required")
bad("wua.install held_back (Client 8.5 lists it, Common 5.14 doesn't; N124)", SI, mut(INST_2016, "/held_back", {"deferral_active": False}), "/held_back")
bad("wua.install result_code (Client 8.5 lists it, Common 5.14 doesn't; N124)", SI, mut(INST_2016, "/updates/0/result_code", 2), "/updates/0/result_code")
bad("wua.install result succeeded (WUA wording)", SI, mut(INST_2016, "/updates/0/result", "succeeded"), "/updates/0/result")
bad("wua.install hresult 0x00000000 on an installed update (N122)", SI, mut(INST_2016, "/updates/0/hresult", "0x00000000"), "/updates/0/hresult")
bad("wua.install hresult in lower case", SI, mut(INST_W11_FAIL, "/updates/0/hresult", "0x8024401c"), "/updates/0/hresult")
bad("wua.install hresult as an integer", SI, mut(INST_W11_FAIL, "/updates/0/hresult", 2149867527), "/updates/0/hresult")
bad("wua.install reason with installed", SI, mut(INST_2016, "/updates/0/reason", "timeout"), "/updates/0/reason")
bad("wua.install reason outside the enum", SI, mut(INST_W11_FAIL, "/updates/0/reason", "unknown"), "/updates/0/reason")
bad("wua.install installed_by with installed", SI, mut(INST_2016, "/updates/0/installed_by", "MMP"), "/updates/0/installed_by")
bad("wua.install installed_by with failed", SI, mut(INST_W11_FAIL, "/updates/0/installed_by", "MMP"), "/updates/0/installed_by")
bad("wua.install staged_by_os without installed_by", SI, mut(INST_STAGED, "/updates/0/installed_by"), "/updates/0/installed_by")
bad("wua.install staged_by_os with reboot_required false", SI, mut(INST_STAGED, "/reboot_required", False), "/reboot_required")
bad("wua.install installed_by 129 characters", SI, mut(INST_RACE, "/updates/0/installed_by", "a" * 129), "/updates/0/installed_by")
bad("wua.install duplicate update_id", SI, mut(INST_2016, "/updates/1/update_id", "563d1041-2048-4977-aadc-614237e30adb"), "/updates/1/update_id")
bad("wua.install kb lowercase", SI, mut(INST_2016, "/updates/0/kb", "kb5131291"), "/updates/0/kb")

# worst case within the caps fits the 256 KiB structured cap (N121); checked here and in Go, not stored
_E = "\U0001F600"
_WORST = {"source_used": "wsus", "source_endpoint": "http://" + "w" * 505, "truncated": True, "held_back": {"paused_until": 2 ** 53 - 1, "quality_deferral_days": 365, "feature_deferral_days": 365,
          "deferral_active": False}, "updates": [{"update_id": "%08x-0000-4000-8000-000000000000" % i, "kb": "KB12345678", "title": _E * 200,
          "categories": [_E * 63 + chr(0x41 + j) for j in range(6)], "severity": "Important", "size": 2 ** 53 - 1, "reboot": "always"}
          for i in range(100)]}
assert schemas.validate(SC, _WORST) == {"code": "", "path": ""}
assert ref.jcs_len(_WORST) == 250510 <= 256 * 1024, ref.jcs_len(_WORST)
# slice 9b: the largest pkg.* results fit the 256 KiB structured cap
_PN, _PV = "a" * 128, "1" * 100
_PL_WORST = {"manager": "zypper", "updates": [{"name": _PN, "from": _PV, "to": _PV, "security": False}] * 500, "security_known": False,
             "truncated": True, "repos_refused": [{"id": "\u00e5" * 128, "reason": "valid_until_off"}] * 100,
             "learned_hosts": ["https://" + "a" * 253] * 128, "reason": "dpkg_interrupted"}
assert schemas.validate("structured/pkg.list_updates", {k: v for k, v in _PL_WORST.items() if k != "reason"}) == {"code": "", "path": ""}
assert ref.jcs_len(_PL_WORST) <= 256 * 1024, ref.jcs_len(_PL_WORST)
_PU_WORST = {"manager": "zypper", "scope": "packages", "installed": [{"name": _PN, "from": _PV, "to": _PV}] * 250,
             "failed": [{"name": _PN, "from": _PV, "to": _PV}] * 250, "truncated": True, "reboot_required": True,
             "audit": {"interrupted": True, "repaired": True}, "repos_refused": [{"id": "\u00e5" * 128, "reason": "valid_until_off"}] * 100,
             "learned_hosts": ["https://" + "a" * 253] * 128}
assert schemas.validate("structured/pkg.upgrade", _PU_WORST) == {"code": "", "path": ""}
assert ref.jcs_len(_PU_WORST) <= 256 * 1024, ref.jcs_len(_PU_WORST)

cases = []
names = set()
for name, typ, payload, want in C:
    assert name not in names, name
    names.add(name)
    exp = {"code": "", "path": ""} if want == "ok" else {"code": "E_SCHEMA", "path": want}
    if typ.startswith("builtin/"):
        action = typ[len("builtin/"):]
        for t, v in (("RESULT", payload), ("structured/" + action, payload.get("structured"))):
            if v is not None and schemas.validate(t, v) != {"code": "", "path": ""}:
                sys.exit("schemagen: %r fails %s first: %s" % (name, t, schemas.validate(t, v)))
        got = schemas.builtin_result(action, payload)
    else:
        got = schemas.validate(typ, payload)
    if got != exp:
        sys.exit("schemagen: reference disagrees on %r: want %s, got %s" % (name, exp, got))
    cases.append({"name": name, "input": {"type": typ, "payload": payload}, "expect": exp})

# ---- N71: log level mapping (set log_level), expectations by hand from the change list row
LL = [("journald", 0, "critical"), ("journald", 1, "critical"), ("journald", 2, "critical"), ("journald", 3, "error"),
      ("journald", 4, "warning"), ("journald", 5, "info"), ("journald", 6, "info"), ("journald", 7, "debug"),
      ("journald", 8, None), ("journald", -1, None),
      ("eventlog", 0, "info"), ("eventlog", 1, "critical"), ("eventlog", 2, "error"), ("eventlog", 3, "warning"),
      ("eventlog", 4, "info"), ("eventlog", 5, "debug"), ("eventlog", 6, None), ("eventlog", -1, None),
      ("syslog", 3, None), ("Journald", 3, None)]
ll_cases = []
for src, n, want in LL:
    got = schemas.log_level(src, n)
    if got != want:
        sys.exit("schemagen: log_level(%s, %d): want %s, got %s" % (src, n, want, got))
    ll_cases.append({"name": "%s %d" % (src, n), "input": {"source": src, "n": n},
                     "expect": {"level": want or "", "ok": want is not None}})

# ---- N121 selection (set wua_select): severity, then kb (byte order, null last), then update_id; keep 100
def SU(i, sev, kb):
    return {"update_id": "%08x-0000-4000-8000-%012x" % (i, i), "kb": kb, "severity": sev}
SEL = [
 ("PoC Server 2016 scan: Critical first, then null severity; ties by kb",
  [SU(1, None, "KB890830"), SU(2, "Critical", "KB5131291"), SU(3, None, "KB2267602"), SU(4, "Critical", "KB5131083")], [4, 2, 3, 1], False),
 ("every severity, null last even with a smaller kb", [SU(1, "Low", "KB1000009"), SU(2, None, "KB1000002"), SU(3, "Moderate", "KB1000003"),
                                SU(4, "Important", "KB1000004"), SU(5, "Critical", "KB1000005")], [5, 4, 3, 1, 2], False),
 ("kb in byte order, not numeric (KB5131291 before KB890830)", [SU(1, "Important", "KB890830"), SU(2, "Important", "KB5131291")], [2, 1], False),
 ("a null kb after every kb of the same severity", [SU(1, "Low", None), SU(2, "Low", "KB9999999")], [2, 1], False),
 ("same severity and kb: by update_id", [SU(9, "Critical", "KB5000000"), SU(3, "Critical", "KB5000000")], [3, 9], False),
 ("empty list", [], [], False),
 ("exactly 100: nothing dropped", [SU(i, "Low", "KB%07d" % (1000000 + i)) for i in range(100)], list(range(100)), False),
 ("101: the least severe is dropped, truncated", [SU(i, "Critical", "KB%07d" % (1000000 + i)) for i in range(100)] + [SU(100, None, "KB0000001")],
  list(range(100)), True),
 ("150 mixed: all 40 Critical kept, then Important by kb", [SU(i, "Critical" if i < 40 else "Important", "KB%07d" % (2000000 - i)) for i in range(150)],
  list(range(39, -1, -1)) + list(range(149, 89, -1)), True),
]
# ---- N131 endpoint normalizer (set wua_endpoint) and N130 install outcome (set wua_outcome)
EP = [("http://WSUS01.Example.Test:8530", "http://wsus01.example.test:8530", "PoC Result9 WUServer"),
      (" HTTP://WSUS01.EXAMPLE.TEST:8530/ ", "http://wsus01.example.test:8530", "spaces, upper case, trailing slash"),
      ("https://wsus.corp.example:8531", "https://wsus.corp.example:8531", "https with port"),
      ("http://wsus.corp.example", "http://wsus.corp.example", "no port"),
      ("http://WSUS:8530/ClientWebService//", "http://wsus:8530/ClientWebService", "path case kept, slashes trimmed"),
      ("http://[FD00::1]:8530", "http://[fd00::1]:8530", "IPv6 literal"),
      ("http://10.20.5.7:8530", "http://10.20.5.7:8530", "IPv4"),
      ("http://wsus:80", "http://wsus:80", "default port kept as written"),
      ("http://wsus:8530/?a=1", None, "query"), ("http://wsus:8530#x", None, "fragment"),
      ("http://admin:pw@wsus:8530", None, "userinfo"), ("ftp://wsus:21", None, "scheme"), ("wsus:8530", None, "no scheme"),
      ("1", None, "PoC Result9 UseWUServer value 1"), ("http://", None, "empty host"), ("http://wsus:", None, "empty port"),
      ("http://wsus:0", None, "port 0"), ("http://wsus:65536", None, "port over 65535"), ("http://wsus:85a", None, "port not digits"),
      ("http://-wsus", None, "host starting with -"), ("http://wsus./", None, "host ending with ."), ("http://ws us", None, "space in host"),
      ("http://wsus/a b", None, "space in path"), ("http://" + "w" * 505, "http://" + "w" * 505, "512 characters"),
      ("http://" + "w" * 506, None, "513 characters"), ("", None, "empty")]
ep_cases = []
for raw, want, why in EP:
    got = ref.normalize_endpoint(raw)
    if got != want:
        sys.exit("schemagen: normalize_endpoint(%r) = %r, want %r" % (raw, got, want))
    if got is not None:
        assert schemas.validate(SC, mut(SCAN_WSUS, "/source_endpoint", got)) == {"code": "", "path": ""}, raw
    ep_cases.append({"name": why, "input": {"raw": raw}, "expect": {"endpoint": want or "", "ok": want is not None}})
OC = [("two installed (PoC Result6)", INST_2016, "ok"), ("one failed download (PoC Result5)", INST_W11_FAIL, "failed"),
      ("staged by the OS only", INST_STAGED, "ok"), ("not applicable only (orchestrator race)", INST_RACE, "ok"),
      ("nothing selected: nothing to do (N196)", muts(INST_2016, ("/updates", []), ("/counts/installed", 0), ("/reboot_required", False)), "nothing_to_do"),
      ("nothing selected with reboot_required true: nothing to do (N196)", muts(INST_2016, ("/updates", []), ("/counts/installed", 0)), "nothing_to_do"),
      ("up-to-date via WSUS, all_security (lab WIN11-HOST, N196)", mut(INST_NOSEL, "/reason"), "nothing_to_do"),
      ("nothing selected but a reason: failed, not nothing to do", INST_NOSEL, "failed"),
      ("one failed, nothing else selected", INST_BUSY, "failed"),
      ("result-level reason", INST_NOSEL, "failed"),
      ("101 failures truncated", muts(INST_2016, ("/updates", F100), ("/truncated", True), ("/reboot_required", False),
                                      ("/counts", {"failed": 101, "installed": 0, "not_applicable": 0, "staged_by_os": 0})), "failed"),
      ("100 rows shown installed, 1 failed beyond the rows", muts(INST_2016, ("/updates", [{"kb": "KB5131291", "update_id": u["update_id"],
                                      "result": "installed"} for u in FULL]), ("/truncated", True),
                                      ("/counts", {"failed": 1, "installed": 100, "not_applicable": 0, "staged_by_os": 0})), "failed")]
oc_cases = []
for why, st, want in OC:
    assert schemas.validate(SI, st) == {"code": "", "path": ""}, (why, schemas.validate(SI, st))
    got = ref.install_outcome(st)
    if got != want:
        sys.exit("schemagen: install_outcome %r = %s, want %s" % (why, got, want))
    oc_cases.append({"name": why, "input": {"structured": st}, "expect": {"outcome": want}})

sel_cases = []
for name, ups, want_ids, want_trunc in SEL:
    kept, trunc = ref.select_updates(ups)
    got = [int(u["update_id"][:8], 16) for u in kept]
    if got != want_ids or trunc != want_trunc:
        sys.exit("schemagen: select_updates disagrees on %r: %s %s" % (name, got, trunc))
    sel_cases.append({"name": name, "input": {"updates": ups},
                      "expect": {"kept": [u["update_id"] for u in kept], "truncated": trunc}})

os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "log_level.json"), "w", newline="\n") as f:
    json.dump({"set": "log_level", "spec": "change list v2.18 N71: journald priority / Windows event level -> LOGBATCH level; Client 10.3",
               "cases": ll_cases}, f, indent=1, sort_keys=True)
print("log_level: %d cases" % len(ll_cases))
with open(os.path.join(OUT, "wua_select.json"), "w", newline="\n") as f:
    json.dump({"set": "wua_select", "spec": "change list v2.26 N121: wua result selection, 100 most severe (Critical > Important > Moderate > Low > null), then kb, then update_id",
               "cases": sel_cases}, f, indent=1, sort_keys=True)
print("wua_select: %d cases" % len(sel_cases))
with open(os.path.join(OUT, "wua_endpoint.json"), "w", newline="\n") as f:
    json.dump({"set": "wua_endpoint", "spec": "change list v2.28 N131: WUServer value -> normalized source_endpoint (wua.NormalizeEndpoint)",
               "cases": ep_cases}, f, indent=1, sort_keys=True)
with open(os.path.join(OUT, "wua_outcome.json"), "w", newline="\n") as f:
    json.dump({"set": "wua_outcome", "spec": "change list v2.28 N130, v2.33 N196: install_outcome ok when counts.failed = 0 and something was selected, nothing_to_do when nothing was selected without a reason, else failed (wua.InstallOutcome)",
               "cases": oc_cases}, f, indent=1, sort_keys=True)
print("wua_endpoint: %d cases, wua_outcome: %d cases" % (len(ep_cases), len(oc_cases)))
with open(os.path.join(OUT, "schema.json"), "w", newline="\n") as f:
    json.dump({"set": "schema", "spec": "LLD Common v0.18 4.3, 5.1-5.14; Client v0.24 8.11, 9; change list v2.18 N48-N70 (N68-N70 as decided 18 Nov)",
               "order": "members in JCS order over present and declared names; then cross-member rules; first failure wins",
               "cases": cases}, f, indent=1, sort_keys=True)
print("schema: %d cases" % len(cases))
