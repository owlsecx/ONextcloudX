from __future__ import annotations

from pathlib import Path
from typing import Dict, List
import json
import os
import shutil
import tempfile

from .audit_scoring import audit_targets, build_instance
from .config import CONFIG
from .config_php_io import parse_config_php
from .context import Ctx
from .exports import EXPORTERS
from .instance import Instance
from .php_parser import ParseError
from .rendering import render_result
from .rule_catalogue import RULES
from .secret_helpers import mask_secret
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = [
    "changeme-secret-123", "abc123", "ncdb12", "SmtpPassw0rd!2024", "LeakedOccSecretValue-0042",
    "kQ7vR2mXp9LzT4wB8nF1sJ6hY3cD5gA0eU7iO2qW9rT4yP1x", "Zt8Kp3VmQ9wR2xL7nB4cF6hJ1sD0gA5e",
    "gR4pL8sN2vX6zB0mQ5wT9yK3cH7jF1dA", "AWSSECRETdemo0123456789abcdef", "old-oc-secret-1",
]

_DEMO_WEAK_CONFIG = r"""<?php
// ONextcloudX demo — deliberately insecure Nextcloud config.php
$CONFIG = array (
  'instanceid' => 'ocdemo1234', 'passwordsalt' => 'abc123', 'secret' => 'changeme-secret-123',
  'trusted_domains' =>
  array (
    0 => '*',
    1 => '192.168.1.50',
  ),
  'trusted_proxies' => ['0.0.0.0/0'], 'forwarded_for_headers' => array('HTTP_X_FORWARDED_FOR'),
  'datadirectory' => '@W@/data', 'dbtype' => 'mysql', 'version' => '25.0.3.2',
  'overwrite.cli.url' => 'http://cloud.example.com',
  'overwriteprotocol' => 'http', 'dbname' => 'nextcloud', 'dbhost' => 'db.internal.example.com:3306',
  'dbport' => '', 'dbtableprefix' => 'oc_', 'dbuser' => 'root', 'dbpassword' => 'ncdb12', 'installed' => true,
  'debug' => true, 'maintenance' => true, 'loglevel' => 0, 'log_type' => 'file', 'logfile' => '@W@/nextcloud.log',
  'check_for_working_wellknown_setup' => false, 'appstoreenabled' => true,
  'appstoreurl' => 'http://apps.example-mirror.net/api/v1',
  'has_internet_connection' => false, 'allow_local_remote_servers' => true,
  'auth.bruteforce.protection.enabled' => false, 'ratelimit.protection.enabled' => false,
  'remember_login_cookie_lifetime' => 60 * 60 * 24 * 365, 'session_lifetime' => 60 * 60 * 24 * 7,
  'hashingCost' => 6, 'sharing.enable_share_mail' => true, 'csrf.optout' => array('/^WebDAVFS/'),
  'integrity.check.disabled' => true, 'upgrade.disable-web' => false, 'htaccess.RewriteBase' => 'nextcloud',
  'files_external_allow_create_new_local' => true, 'memcache.locking' => '\\OC\\Memcache\\Redis',
  'redis' => array('host' => '10.0.0.20', 'port' => 6379), 'mail_smtpmode' => 'smtp',
  'mail_smtphost' => 'smtp.example.com', 'mail_smtpport' => 587, 'mail_smtpsecure' => '', 'mail_smtpauth' => true,
  'mail_smtpname' => 'cloud@example.com', 'mail_smtppassword' => "SmtpPassw0rd!2024",
  'mail_smtpstreamoptions' => ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]],
  'enabledPreviewProviders' => ['OC\Preview\PNG', 'OC\Preview\SVG'],
  'objectstore' => ['class' => 'OC\Files\ObjectStore\S3', 'arguments' => ['bucket' => 'nc', 'key' => 'AKIADEMO',
                    'secret' => 'AWSSECRETdemo0123456789abcdef']],
  'auth.bruteforce.protection.enable' => false,  # typo kept for the hygiene check
);
"""

_DEMO_WEAK_OCC = """{
  "system": {"secret": "LeakedOccSecretValue-0042", "dbpassword": "ncdb12", "debug": true},
  "apps": {
    "core": {"shareapi_enforce_links_password": "no", "shareapi_default_expire_date": "no",
             "shareapi_allow_public_upload": "yes", "twofactor_enforced": "false",
             "backgroundjobs_mode": "ajax", "encryption_enabled": "no"},
    "files_external": {"allow_user_mounting": "yes", "enabled": "yes"},
    "password_policy": {"minLength": "6", "enabled": "yes"}
  }
}
"""

_DEMO_WEAK_APPS = """Enabled:
  - files: 2.0.0
  - files_external: 1.18.0
  - files_sharing: 1.17.0
  - sharebymail: 1.15.0
  - workflow_script: 1.10.0
  - impersonate: 1.12.0
Disabled:
  - admin_audit
  - encryption
"""

_DEMO_OWNCLOUD_CONFIG = r"""<?php
/* ONextcloudX demo — legacy ownCloud 10 on SQLite */
$CONFIG = [
  "passwordsalt" => "old-oc-secret-1",
  "secret" => "old-oc-secret-1",
  "trusted_domains" => ["10.1.1.5"],
  "datadirectory" => "@O@/data",
  "dbtype" => "sqlite3",
  "version" => "10.8.0.4",
  "forcessl" => false,
  "installed" => true,
  "appstoreurl" => "https://marketplace.owncloud.com",
  "loglevel" => 2,
];
$CONFIG['log_type'] = 'errorlog';
"""

_DEMO_HARD_CONFIG = r"""<?php
// ONextcloudX demo — hardened Nextcloud config.php
$CONFIG = array (
  'instanceid' => 'ochard5678', 'passwordsalt' => 'Zt8Kp3VmQ9wR2xL7nB4cF6hJ1sD0gA5e',
  'secret' => 'kQ7vR2mXp9LzT4wB8nF1sJ6hY3cD5gA0eU7iO2qW9rT4yP1x',
  'trusted_domains' => array ( 0 => 'cloud.example.com' ), 'trusted_proxies' => array ( 0 => '10.0.0.10' ),
  'forwarded_for_headers' => array ( 'HTTP_X_FORWARDED_FOR' ), 'datadirectory' => '@D@', 'dbtype' => 'mysql',
  'version' => '33.0.1.2',
  'overwrite.cli.url' => 'https://cloud.example.com',
  'overwriteprotocol' => 'https', 'overwritehost' => 'cloud.example.com', 'dbname' => 'nextcloud',
  'dbhost' => 'localhost', 'dbuser' => 'nextcloud', 'dbpassword' => 'gR4pL8sN2vX6zB0mQ5wT9yK3cH7jF1dA',
  'installed' => true, 'debug' => false, 'maintenance' => false, 'loglevel' => 2, 'log_type' => 'file',
  'logfile' => '@L@/nextcloud.log', 'logfilemode' => 0640, 'config_is_read_only' => true,
  'knowledgebaseenabled' => false, 'upgrade.disable-web' => true, 'token_auth_enforced' => true,
  'remember_login_cookie_lifetime' => 60*60*24*7, 'session_lifetime' => 60*60*8, 'auto_logout' => true,
  'share_folder' => '/Shared', 'sharing.force_share_accept' => true, 'sharing.enable_share_mail' => false,
  'files_external_allow_create_new_local' => false, 'memcache.local' => '\\OC\\Memcache\\APCu',
  'memcache.distributed' => '\\OC\\Memcache\\Redis', 'memcache.locking' => '\\OC\\Memcache\\Redis',
  'redis' => [ 'host' => '/run/redis/redis-server.sock', 'port' => 0, 'password' => getenv('REDIS_PASSWORD') ],
  'mail_smtpmode' => 'smtp', 'mail_smtphost' => 'smtp.example.com', 'mail_smtpport' => 465,
  'mail_smtpsecure' => 'ssl', 'mail_smtpauth' => false, 'default_phone_region' => 'KW',
);
"""

_DEMO_HARD_OCC = """{
  "system": {"secret": "***REMOVED SENSITIVE VALUE***", "dbpassword": "***REMOVED SENSITIVE VALUE***"},
  "apps": {
    "core": {"shareapi_enforce_links_password": "yes", "shareapi_default_expire_date": "yes",
             "shareapi_enforce_expire_date": "yes", "shareapi_expire_after_n_days": "7",
             "shareapi_allow_public_upload": "no", "shareapi_allow_share_dialog_user_enumeration": "no",
             "twofactor_enforced": "true", "backgroundjobs_mode": "cron", "encryption_enabled": "no"},
    "password_policy": {"minLength": "12", "enabled": "yes"}
  }
}
"""

_DEMO_HARD_APPS = """{"enabled": {"files": "2.0.0", "files_sharing": "1.21.0", "admin_audit": "1.21.0",
 "twofactor_totp": "13.0.0", "password_policy": "3.0.0"},
 "disabled": {"files_external": "1.23.0", "encryption": "2.19.0", "workflow_script": "1.15.0"}}
"""

_DEMO_HTACCESS = """<IfModule mod_headers.c>
  Header always set X-Content-Type-Options "nosniff"
  Header always set X-Robots-Tag "noindex, nofollow"
</IfModule>
#### DO NOT CHANGE ANYTHING ABOVE THIS LINE ####
ErrorDocument 403 /
<IfModule mod_rewrite.c>
  RewriteEngine on
  RewriteBase /
</IfModule>
"""

_DEMO_EXPECT: Dict[str, List[str]] = {
    "weak-nextcloud": [
        "ONX-001", "ONX-002", "ONX-003", "ONX-005", "ONX-008", "ONX-010", "ONX-011", "ONX-013", "ONX-014",
        "ONX-016", "ONX-020", "ONX-021", "ONX-022", "ONX-023", "ONX-024", "ONX-025", "ONX-027", "ONX-031",
        "ONX-032", "ONX-034", "ONX-035", "ONX-036", "ONX-039", "ONX-041", "ONX-042", "ONX-050", "ONX-053",
        "ONX-054", "ONX-055", "ONX-060", "ONX-061", "ONX-064", "ONX-070", "ONX-071", "ONX-072", "ONX-073",
        "ONX-080", "ONX-081", "ONX-082", "ONX-083", "ONX-090", "ONX-091", "ONX-092", "ONX-100", "ONX-101",
        "ONX-110", "ONX-112", "ONX-113", "ONX-114", "ONX-115", "ONX-116", "ONX-117", "ONX-119", "ONX-130",
        "ONX-132", "ONX-140", "ONX-144", "ONX-150", "ONX-194",
    ],
    "weak-owncloud": ["ONX-011", "ONX-015", "ONX-031", "ONX-032", "ONX-040", "ONX-050", "ONX-063", "ONX-151",
                      "ONX-152", "ONX-143"],
}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_build(tmp: Path) -> Dict[str, Instance]:
    ctx = Ctx(None)
    # weak Nextcloud — data inside webroot, loose modes
    w = tmp / "weak-nextcloud"
    (w / "data").mkdir(parents=True)
    _demo_write(w / "index.php", "<?php // stub\n", 0o644)
    _demo_write(w / "config" / "config.php", _DEMO_WEAK_CONFIG.replace("@W@", str(w)), 0o644)
    os.chmod(w / "config", 0o777)
    _demo_write(w / "data" / "nextcloud.log", "{}\n", 0o644)
    os.chmod(w / "data", 0o777)
    occ_w = _demo_write(tmp / "exports" / "weak-occ-config.json", _DEMO_WEAK_OCC, 0o644)
    apps_w = _demo_write(tmp / "exports" / "weak-app-list.txt", _DEMO_WEAK_APPS, 0o644)
    # weak ownCloud — sqlite with several users
    o = tmp / "weak-owncloud"
    for u in ("alice", "bob", "carol"):
        (o / "data" / u / "files").mkdir(parents=True)
    _demo_write(o / "data" / ".ocdata", "", 0o640)
    _demo_write(o / "index.php", "<?php // stub\n", 0o644)
    _demo_write(o / "config" / "config.php", _DEMO_OWNCLOUD_CONFIG.replace("@O@", str(o)), 0o660)
    os.chmod(o / "data", 0o750)
    os.chmod(o / "config", 0o750)
    # hardened Nextcloud — data and log outside the webroot
    h = tmp / "hard-nextcloud" / "www"
    d = tmp / "hard-nextcloud" / "data"
    lg = tmp / "hard-nextcloud" / "log"
    d.mkdir(parents=True)
    lg.mkdir(parents=True)
    _demo_write(d / ".ocdata", "", 0o640)
    _demo_write(lg / "nextcloud.log", "{}\n", 0o640)
    os.chmod(d, 0o750)
    _demo_write(h / "index.php", "<?php // stub\n", 0o644)
    _demo_write(h / ".htaccess", _DEMO_HTACCESS, 0o644)
    _demo_write(h / ".user.ini", "output_buffering=0\n", 0o644)
    _demo_write(h / "config" / ".htaccess", "Require all denied\n", 0o644)
    _demo_write(h / "config" / "config.php",
                _DEMO_HARD_CONFIG.replace("@D@", str(d)).replace("@L@", str(lg)), 0o640)
    os.chmod(h / "config", 0o750)
    occ_h = _demo_write(tmp / "exports" / "hard-occ-config.json", _DEMO_HARD_OCC, 0o600)
    apps_h = _demo_write(tmp / "exports" / "hard-app-list.json", _DEMO_HARD_APPS, 0o600)
    return {
        "weak-nextcloud": build_instance(ctx, install=w, occ=[occ_w], apps=[apps_w]),
        "weak-owncloud": build_instance(ctx, install=o),
        "hard-nextcloud": build_instance(ctx, install=h, occ=[occ_h], apps=[apps_h]),
    }

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="onextcloudx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        ctx = Ctx(None)
        res_w = audit_targets([built["weak-nextcloud"], built["weak-owncloud"]], ctx)
        res_h = audit_targets([built["hard-nextcloud"]], ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by = {Path(r["path"]).name: r for r in res_w["reports"]}
        for key, exp in _DEMO_EXPECT.items():
            section(key)
            r = by.get(key)
            got = {f["rule"] for f in r["findings"]} if r else set()
            for rid in exp:
                if rid in got:
                    ok(rid + "  " + RULES[rid]["title"])
                else:
                    err(rid + "  MISSED — " + RULES[rid]["title"])
                    missed.append(key + ":" + rid)
            if r and r["score"]["grade"] not in ("E", "F"):
                err(key + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        section("hardened Nextcloud")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                ok("hardened instance: no medium/high/critical findings (grade " + r["score"]["grade"] + ", " +
                   str(r["score"]["score"]) + "/100)")
            if r["score"]["grade"] not in ("A+", "A"):
                err("hardened grade " + r["score"]["grade"] + " (expected A/A+)")
                missed.append("hardened-grade")
        section("parser safety")
        try:
            parse_config_php("<?php $CONFIG = array('a' => system('id'));")
            err("executable construct was accepted by the parser")
            missed.append("parser-exec")
        except ParseError:
            ok("system() inside config.php rejected — never evaluated")
        try:
            data, _l, _d, _s = parse_config_php("<?php\n$CONFIG = ['x' => 'a' . 'b', 'n' => 2*3, 'l' => [1, 2]];")
            if data != {"x": "ab", "n": 6, "l": [1, 2]}:
                raise ParseError("unexpected value " + repr(data))
            ok("literal subset evaluated correctly (concat, arithmetic, nested arrays)")
        except ParseError as e:
            err("literal parse failed: " + e.msg)
            missed.append("parser-literal")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if len(s) > 6 and s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened instance clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc

# ══ HARDENED TEMPLATES ══════════════════════════════════════════
