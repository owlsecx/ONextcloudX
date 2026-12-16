from __future__ import annotations

from typing import Dict, List, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


_OFFICIAL_APPSTORE_HOSTS: Set[str] = {"apps.nextcloud.com", "marketplace.owncloud.com"}

_SECRET_KEYS: Set[str] = {
    "secret", "passwordsalt", "dbpassword", "mail_smtppassword", "instanceid_secret",
    "password", "pass", "key", "secretkey", "secret_key", "token", "shared_secret", "ldap_agent_password",
    "turn_server_secret", "signaling_secret", "app_password", "client_secret", "api_key", "apikey",
}

_SECRET_KEY_RE = re.compile(r"(pass(word|wd)?|secret|token|api_?key|private|credential|salt|^key$)", re.I)

_COMMON_PASSWORDS: Set[str] = set("""
password passw0rd password1 123456 1234567 12345678 123456789 1234567890 qwerty admin admin123 root toor
nextcloud owncloud nextcloud123 owncloud123 changeme secret letmein welcome default test test123 mysql
postgres redis oc_admin ncadmin dbpass dbpassword example demo mypassword p@ssw0rd 000000 111111
""".split())

_SUPERUSER_DB_ACCOUNTS: Set[str] = {"root", "postgres", "sa", "admin", "mysql", "rdsadmin", "azure_superuser"}

_RISKY_APPS: Dict[str, str] = {
    "workflow_script": "ONX-112", "impersonate": "ONX-113",
}

_SECURITY_KEYS: Set[str] = {
    "debug", "trusted_domains", "trusted_proxies", "overwriteprotocol", "forcessl", "datadirectory",
    "allow_local_remote_servers", "auth.bruteforce.protection.enabled", "ratelimit.protection.enabled",
    "integrity.check.disabled", "appstoreenabled", "appstoreurl", "loglevel", "logfile", "maintenance",
    "remember_login_cookie_lifetime", "session_lifetime", "upgrade.disable-web", "filelocking.enabled",
    "check_for_working_wellknown_setup", "token_auth_enforced", "mail_smtpsecure", "csrf.optout",
    "config_is_read_only", "files_external_allow_create_new_local", "sharing.enable_share_mail",
    "hashingCost", "overwrite.cli.url", "forwarded_for_headers", "check_data_directory_permissions",
}

# Major-version advisories that justify a high finding regardless of EOL policy.
_CRITICAL_VERSIONS: List[Tuple[str, str, str]] = [
    # (product, regex on version, note)
    ("owncloud", r"^10\.(\d|1[0-3])\.", "ownCloud 10.0–10.13: graphapi phpinfo() disclosure CVE-2023-49103 class"),
    ("nextcloud", r"^(1\d|2[0-4])\.", "Nextcloud <= 24: multiple unpatched critical advisories since EOL"),
]

# ══ PATH HELPERS (--root aware) ═════════════════════════════════
