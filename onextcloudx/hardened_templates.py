from __future__ import annotations

from typing import Dict, Optional, Tuple
import re
import textwrap

from .rule_catalogue import RULES
from .severity import CATEGORIES, PRODUCTS

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "config": ("config.hardened.php", r"""<?php
// ── ONextcloudX hardened baseline — Nextcloud 31+ config/config.php ──
// Merge with your generated values (instanceid / passwordsalt / secret / dbpassword).
// File mode: chown root:www-data config.php && chmod 0640 config.php
$CONFIG = array (
  'trusted_domains' => array ( 0 => 'cloud.example.com' ),
  'trusted_proxies'   => array ( 0 => '10.0.0.10' ),          // exact reverse-proxy IPs only
  'forwarded_for_headers' => array ( 'HTTP_X_FORWARDED_FOR' ), 'overwriteprotocol' => 'https',
  'overwrite.cli.url' => 'https://cloud.example.com',
  'datadirectory'     => '/var/lib/nextcloud/data',          // OUTSIDE the webroot, chmod 0750
  'dbtype'            => 'pgsql',                            // or mysql — never sqlite for multi-user
  'dbhost' => 'localhost',
  'dbuser'            => 'nextcloud',                        // dedicated, non-superuser
  'debug' => false, 'loglevel' => 2, 'log_type' => 'file',
  'logfile'           => '/var/log/nextcloud/nextcloud.log', // outside the webroot, 0640
  'logfilemode' => 0640, 'config_is_read_only' => true, 'upgrade.disable-web' => true,
  'knowledgebaseenabled' => false, 'auth.bruteforce.protection.enabled' => true,
  'ratelimit.protection.enabled' => true, 'token_auth_enforced' => true,
  'remember_login_cookie_lifetime' => 60*60*24*7, 'session_lifetime' => 60*60*8, 'auto_logout' => true,
  'allow_local_remote_servers' => false, 'check_for_working_wellknown_setup' => true,
  'files_external_allow_create_new_local' => false, 'share_folder' => '/Shared',
  'sharing.force_share_accept' => true, 'sharing.enable_share_mail' => false,
  'memcache.local' => '\OC\Memcache\APCu', 'memcache.distributed' => '\OC\Memcache\Redis',
  'memcache.locking' => '\OC\Memcache\Redis',
  'redis' => array (
    'host'     => '/run/redis/redis-server.sock',
    'port'     => 0,
    'password' => getenv('REDIS_PASSWORD'),
  ),
  'mail_smtpmode' => 'smtp', 'mail_smtphost' => 'smtp.example.com', 'mail_smtpport' => 465,
  'mail_smtpsecure' => 'ssl', 'maintenance' => false,
);
"""),
    "occ": ("nextcloud-harden-occ.sh", """#!/bin/sh
# ── ONextcloudX hardened baseline — app configuration via occ (run as the web user) ──
OCC="sudo -u www-data php /var/www/nextcloud/occ"
$OCC config:app:set core shareapi_enforce_links_password --value=yes
$OCC config:app:set core shareapi_default_expire_date --value=yes
$OCC config:app:set core shareapi_enforce_expire_date --value=yes
$OCC config:app:set core shareapi_expire_after_n_days --value=7
$OCC config:app:set core shareapi_allow_public_upload --value=no
$OCC config:app:set core shareapi_allow_share_dialog_user_enumeration --value=no
$OCC config:app:set password_policy minLength --value=12
$OCC config:app:set files_external allow_user_mounting --value=no
$OCC background:cron
$OCC app:enable admin_audit
$OCC app:enable twofactor_totp && $OCC twofactorauth:enforce --on
$OCC app:disable workflow_script || true
$OCC app:disable impersonate || true
$OCC maintenance:update:htaccess
$OCC integrity:check-core
# audit export (secrets masked by occ when --private is omitted):
$OCC config:list > /root/nextcloud-config.json && chmod 0600 /root/nextcloud-config.json
$OCC app:list --output=json > /root/nextcloud-apps.json
"""),
    "perms": ("nextcloud-perms.sh", """#!/bin/sh
# ── ONextcloudX hardened baseline — ownership & permissions ──
NC=/var/www/nextcloud
DATA=/var/lib/nextcloud/data
chown -R root:www-data "$NC"
find "$NC" -type d -exec chmod 0755 {} +
find "$NC" -type f -exec chmod 0644 {} +
chown -R www-data:www-data "$NC/apps" "$NC/config"
chmod 0750 "$NC/config"
chmod 0640 "$NC"/config/*.php
chown -R www-data:www-data "$DATA"
chmod 0750 "$DATA"
touch "$DATA/.ocdata"
install -d -o www-data -g adm -m 0750 /var/log/nextcloud
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("config", "occ", "perms"))

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "ONX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + ("Nextcloud / ownCloud" if r["product"] == "all" else PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)

# ══ INTERACTIVE MODULES ═════════════════════════════════════════
