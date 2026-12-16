from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit
import json
import re
import stat

from .config import CONFIG
from .file_helpers import _bits, _read, file_mode, is_inside, mode_str
from .instance import Instance
from .knowledge_base import _CRITICAL_VERSIONS, _OFFICIAL_APPSTORE_HOSTS, _RISKY_APPS, _SECRET_KEY_RE, _SECURITY_KEYS, _SUPERUSER_DB_ACCOUNTS
from .php_parser import PhpExpr, _DANGEROUS_IDS
from .rule_catalogue import finding
from .secret_helpers import mask_secret, secret_weakness
from .severity import PRODUCTS
from .value_helpers import as_int, as_list, cidr_prefix, closest_key, is_ip, is_local_host, parse_version, tb

# ═══════════════════════════════════════════════════════════════
# CHECKS — core, domains, auth, secrets, db, data, logging, sharing, apps, perms
# ═══════════════════════════════════════════════════════════════


def _ev(key: str, v: Any) -> str:
    if isinstance(v, PhpExpr):
        return key + " = " + str(v)
    if isinstance(v, bool):
        return key + " => " + ("true" if v else "false")
    if isinstance(v, str):
        return key + " => '" + v[:100] + "'"
    return key + " => " + json.dumps(v, default=str)[:120]

# ── checks: core ────────────────────

def check_core(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if tb(n.get("debug")) is True:
        ff.append(n.F("ONX-001", "debug", _ev("debug", n.get("debug"))))
    if tb(n.get("maintenance")) is True:
        ff.append(n.F("ONX-002", "maintenance", _ev("maintenance", True)))
    if n.has("upgrade.disable-web") and tb(n.get("upgrade.disable-web")) is False:
        ff.append(n.F("ONX-003", "upgrade.disable-web", _ev("upgrade.disable-web", False)))
    elif not n.has("upgrade.disable-web") and n.config_files:
        ff.append(n.F("ONX-003", "", "upgrade.disable-web not set (web updater enabled by default)"))
    if tb(n.get("knowledgebaseenabled", True)) is not False:
        ff.append(n.F("ONX-004", "knowledgebaseenabled", "knowledgebaseenabled " +
                      ("=> true" if n.has("knowledgebaseenabled") else "not set (default true)")))
    if tb(n.get("has_internet_connection", True)) is False:
        on = []
        if tb(n.get("appstoreenabled", True)) is not False:
            on.append("appstoreenabled")
        if tb(n.get("updatechecker", True)) is not False:
            on.append("updatechecker")
        if on:
            ff.append(n.F("ONX-005", "has_internet_connection",
                          "has_internet_connection => false but " + ", ".join(on) + " still on"))
    if tb(n.get("updatechecker", True)) is False:
        ff.append(n.F("ONX-006", "updatechecker", _ev("updatechecker", False)))
    if n.has("installed") and tb(n.get("installed")) is False:
        ff.append(n.F("ONX-007", "installed", _ev("installed", False), severity="high"))
    if n.has("csrf.optout") and as_list(n.get("csrf.optout")):
        ff.append(n.F("ONX-008", "csrf.optout", "csrf.optout = " +
                      ", ".join(str(x) for x in as_list(n.get("csrf.optout")))[:120]))
    if n.config_files and tb(n.get("config_is_read_only", False)) is not True:
        ff.append(n.F("ONX-009", "config_is_read_only", "config_is_read_only " +
                      ("=> false" if n.has("config_is_read_only") else "not set")))
    return ff

# ── checks: domains / proxies / https ────────────────────

def check_domains(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    td = [str(x) for x in as_list(n.get("trusted_domains")) if not isinstance(x, PhpExpr)]
    if not n.has("trusted_domains") or not td:
        if not any(isinstance(x, PhpExpr) for x in as_list(n.get("trusted_domains"))):
            ff.append(n.F("ONX-012", "trusted_domains", "trusted_domains " +
                          ("is empty" if n.has("trusted_domains") else "not defined")))
    else:
        wild = [d for d in td if d.strip() == "*" or d.strip().startswith("*") or d.strip() in ("0.0.0.0", "::")]
        if wild:
            ff.append(n.F("ONX-010", "trusted_domains", "trusted_domains contains " + ", ".join(repr(w) for w in wild),
                          severity="high" if any(w.strip() in ("*", "0.0.0.0", "::") for w in wild) else "medium"))
        names = [d for d in td if d.strip() not in ("*",)]
        if names and all(is_ip(d) or is_local_host(d) for d in names):
            ff.append(n.F("ONX-011", "trusted_domains", "trusted_domains = " + ", ".join(names)[:120]))
    op = str(n.get("overwriteprotocol", "") or "").strip().lower()
    if op == "http":
        ff.append(n.F("ONX-013", "overwriteprotocol", _ev("overwriteprotocol", "http")))
    cli = str(n.get("overwrite.cli.url", "") or "")
    if cli.lower().startswith("http://") and not is_local_host(cli):
        ff.append(n.F("ONX-014", "overwrite.cli.url", _ev("overwrite.cli.url", cli)))
    if n.has("forcessl") and tb(n.get("forcessl")) is False:
        ff.append(n.F("ONX-015", "forcessl", _ev("forcessl", False)))
    elif n.product == "owncloud" and not n.has("forcessl") and op != "https":
        ff.append(n.F("ONX-015", "", "ownCloud without forcessl / overwriteprotocol https", severity="low"))
    tp = [str(x).strip() for x in as_list(n.get("trusted_proxies")) if not isinstance(x, PhpExpr)]
    allp = [x for x in tp if x in ("*", "0.0.0.0/0", "::/0", "0.0.0.0", "0/0") or
            (cidr_prefix(x) is not None and cidr_prefix(x)[1] == 0)]  # type: ignore[index]
    if allp:
        ff.append(n.F("ONX-016", "trusted_proxies", "trusted_proxies = " + ", ".join(allp)))
    else:
        broad = []
        for x in tp:
            cp = cidr_prefix(x)
            if cp and ((cp[0] == 4 and cp[1] <= 12) or (cp[0] == 6 and cp[1] <= 32)):
                broad.append(x)
        if broad:
            ff.append(n.F("ONX-018", "trusted_proxies", "trusted_proxies = " + ", ".join(broad)))
    if n.has("forwarded_for_headers") and not tp:
        ff.append(n.F("ONX-017", "forwarded_for_headers", "forwarded_for_headers set, trusted_proxies empty"))
    if n.has("overwritehost") and op != "https":
        ff.append(n.F("ONX-019", "overwritehost", "overwritehost => '" + str(n.get("overwritehost")) +
                      "', overwriteprotocol " + (repr(op) if op else "unset")))
    return ff

# ── checks: auth / session ────────────────────

def check_auth(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if tb(n.get("auth.bruteforce.protection.enabled", True)) is False:
        ff.append(n.F("ONX-020", "auth.bruteforce.protection.enabled",
                      _ev("auth.bruteforce.protection.enabled", False)))
    if tb(n.get("ratelimit.protection.enabled", True)) is False:
        ff.append(n.F("ONX-021", "ratelimit.protection.enabled", _ev("ratelimit.protection.enabled", False)))
    rl = as_int(n.get("remember_login_cookie_lifetime"))
    max_days = int(CONFIG.get("max_cookie_days", 30))
    if rl is not None and rl > max_days * 86400:
        ff.append(n.F("ONX-022", "remember_login_cookie_lifetime", "remember_login_cookie_lifetime = " +
                      str(rl) + "s (" + str(round(rl / 86400, 1)) + " days > " + str(max_days) + ")",
                      severity="medium" if rl > 90 * 86400 else "low"))
    sl = as_int(n.get("session_lifetime"))
    max_h = int(CONFIG.get("max_session_hours", 24))
    if sl is not None and sl > max_h * 3600:
        ff.append(n.F("ONX-023", "session_lifetime", "session_lifetime = " + str(sl) + "s (" +
                      str(round(sl / 3600, 1)) + " h > " + str(max_h) + " h)"))
    hc = as_int(n.get("hashingCost"))
    if hc is not None and hc < 10:
        ff.append(n.F("ONX-024", "hashingCost", "hashingCost = " + str(hc)))
    if n.have_occ:
        te = str(n.app("core", "twofactor_enforced", "false")).lower()
        if te not in ("true", "yes", "1"):
            ff.append(n.F("ONX-025", "", "core.twofactor_enforced = " + te, file=n.disp(n.occ_files[0])))
        ml = as_int(n.app("password_policy", "minLength"))
        if ml is not None and ml < 10:
            ff.append(n.F("ONX-027", "", "password_policy.minLength = " + str(ml), file=n.disp(n.occ_files[0])))
    if n.has("token_auth_enforced") and tb(n.get("token_auth_enforced")) is False:
        ff.append(n.F("ONX-026", "token_auth_enforced", _ev("token_auth_enforced", False)))
    if tb(n.get("session_relaxed_expiry", False)) is True:
        ff.append(n.F("ONX-028", "session_relaxed_expiry", _ev("session_relaxed_expiry", True)))
    return ff

# ── checks: secrets ────────────────────

def check_secrets(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not n.config_files and not n.have_occ:
        return ff
    sec = n.get("secret")
    min_len = int(CONFIG.get("min_secret_length", 30))
    if sec is None or sec == "":
        if n.config_files:
            ff.append(n.F("ONX-030", "secret", "secret " + ("is empty" if n.has("secret") else "not defined")))
    elif isinstance(sec, str):
        why = secret_weakness(sec, min_len)
        if why:
            ff.append(n.F("ONX-031", "secret", "secret = " + mask_secret(sec) + " — " + why))
    salt = n.get("passwordsalt")
    min_salt = int(CONFIG.get("min_salt_length", 20))
    if n.config_files and (salt is None or (isinstance(salt, str) and len(salt) < min_salt)):
        ff.append(n.F("ONX-032", "passwordsalt", "passwordsalt " +
                      ("not defined" if salt is None else "= " + mask_secret(salt) + " (" + str(len(salt)) +
                       " < " + str(min_salt) + ")")))
    dbt = str(n.get("dbtype", "") or "").lower()
    dbp = n.get("dbpassword")
    if dbt and dbt != "sqlite" and dbt != "sqlite3":
        if isinstance(dbp, str) or dbp is None:
            why2 = secret_weakness(dbp or "", int(CONFIG.get("min_db_password", 12)))
            if why2:
                ff.append(n.F("ONX-034", "dbpassword", "dbpassword = " + mask_secret(dbp or "") + " — " + why2))
            else:
                ff.append(n.F("ONX-033", "dbpassword", "dbpassword = " + mask_secret(dbp)))
    sp = n.get("mail_smtppassword")
    if isinstance(sp, str) and sp:
        ff.append(n.F("ONX-035", "mail_smtppassword", "mail_smtppassword = " + mask_secret(sp)))
    lc = n.get("log.condition")
    if isinstance(lc, dict) and isinstance(lc.get("shared_secret"), str) and lc.get("shared_secret"):
        ff.append(n.F("ONX-038", "log.condition", "log.condition.shared_secret = " + mask_secret(lc["shared_secret"])))
    obs = n.get("objectstore")
    if isinstance(obs, dict):
        args = obs.get("arguments") if isinstance(obs.get("arguments"), dict) else obs
        leaked = [k for k, v in args.items() if isinstance(v, str) and v and _SECRET_KEY_RE.search(str(k))]
        if leaked:
            ff.append(n.F("ONX-039", "objectstore", "objectstore arguments: " + ", ".join(
                k + "=" + mask_secret(args[k]) for k in leaked)))
    for disp, paths in n.occ_secret_paths:
        p = None
        for op in n.occ_files:
            if n.disp(op) == disp:
                p = op
        loose = p is not None and CONFIG.get("check_perms", True) and _bits(p, 0o044)
        ff.append(n.F("ONX-036" if loose else "ONX-037", "", str(len(paths)) + " clear-text secret(s): " +
                      ", ".join(paths[:4]) + ("…" if len(paths) > 4 else "") +
                      (" — file mode " + mode_str(p) if p is not None else ""), file=disp))
    return ff

# ── checks: database ────────────────────

def _user_count_hint(n: Instance) -> int:
    """Best-effort guess of user count (occ apps / data dir entries)."""
    cnt = 0
    dd = n.get("datadirectory")
    if isinstance(dd, str) and dd:
        rp = n.ctx.real(dd)
        try:
            skip = {"appdata", "files_external", "updater", "__groupfolders", "lost+found"}
            for e in rp.iterdir():
                if e.is_dir() and not e.name.startswith((".", "appdata_", "updater-")) and e.name not in skip \
                        and (e / "files").is_dir():
                    cnt += 1
        except OSError:
            pass
    if n.have_apps and any(a in n.apps_enabled for a in ("user_ldap", "user_saml", "user_oidc", "groupfolders")):
        cnt = max(cnt, 99)
    if n.occ_apps.get("files_sharing") or tb(n.get("sharing.enable_share_mail")) is True:
        cnt = max(cnt, 2)
    return cnt

def check_database(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    dbt = str(n.get("dbtype", "") or "").lower()
    if dbt in ("sqlite", "sqlite3"):
        users = _user_count_hint(n)
        if users >= int(CONFIG.get("multi_user_threshold", 2)):
            ff.append(n.F("ONX-040", "dbtype", "dbtype => '" + dbt + "' with ~" + (str(users) if users < 99 else "many") +
                          " users / multi-user features"))
        else:
            ff.append(n.F("ONX-043", "dbtype", "dbtype => '" + dbt + "'"))
        return ff
    if not dbt:
        return ff
    user = str(n.get("dbuser", "") or "")
    if user.lower() in _SUPERUSER_DB_ACCOUNTS:
        ff.append(n.F("ONX-041", "dbuser", "dbuser => '" + user + "' (" + dbt + ")"))
    host = str(n.get("dbhost", "") or "")
    if host and not is_local_host(host) and not isinstance(n.get("dbhost"), PhpExpr):
        opts = n.get("dbdriveroptions")
        s = json.dumps(opts, default=str).lower() if opts else ""
        if not any(x in s for x in ("ssl", "1009", "1010", "1012", "1014", "sslmode", "tls")) and \
                str(n.get("pgsql_ssl", "")).lower() not in ("true", "1"):
            ff.append(n.F("ONX-042", "dbhost", "dbhost => '" + host + "', no TLS in dbdriveroptions"))
    return ff

# ── checks: data directory ────────────────────

def _deny_htaccess(p: Path) -> bool:
    try:
        t = (p / ".htaccess").read_text(encoding="utf-8", errors="replace").lower()
    except OSError:
        return False
    return ("deny from all" in t) or ("require all denied" in t)

def check_datadir(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    wr = n.webroot()
    dd = n.get("datadirectory")
    if isinstance(dd, PhpExpr):
        return ff
    if not dd:
        if n.config_files and tb(n.get("installed", True)) is not False:
            ff.append(n.F("ONX-051", "", "datadirectory not set" + (" → " + wr + "/data" if wr else "")))
        if wr:
            dd = wr.rstrip("/") + "/data"
        else:
            return ff
    dd = str(dd)
    inside = bool(wr) and is_inside(dd, wr or "")
    if inside:
        ff.append(n.F("ONX-050", "datadirectory", "datadirectory '" + dd + "' is inside webroot '" + str(wr) + "'"))
    if tb(n.get("check_data_directory_permissions", True)) is False:
        ff.append(n.F("ONX-056", "check_data_directory_permissions",
                      _ev("check_data_directory_permissions", False)))
    if not CONFIG.get("check_data_dirs", True):
        return ff
    rp = n.ctx.real(dd)
    if not rp.is_dir():
        return ff
    m = file_mode(rp)
    disp = n.disp(rp)
    if CONFIG.get("check_perms", True) and m is not None:
        if m & stat.S_IWOTH:
            ff.append(n.F("ONX-053", "", disp + " mode " + mode_str(rp), file=disp))
        elif m & stat.S_IROTH or m & stat.S_IXOTH:
            ff.append(n.F("ONX-052", "", disp + " mode " + mode_str(rp), file=disp,
                          severity="high" if m & stat.S_IROTH else "medium"))
        if m & stat.S_IWGRP and not m & stat.S_IWOTH:
            ff.append(n.F("ONX-057", "", disp + " mode " + mode_str(rp) + " (group-writable)", file=disp,
                          severity="low"))
        lf = rp / "nextcloud.log"
        if lf.is_file() and _bits(lf, stat.S_IROTH) and not n.has("logfile"):
            ff.append(n.F("ONX-062", "", n.disp(lf) + " mode " + mode_str(lf), file=n.disp(lf)))
    if tb(n.get("installed", True)) is not False and not (rp / ".ocdata").exists():
        ff.append(n.F("ONX-054", "", disp + "/.ocdata missing", file=disp))
    if inside and not _deny_htaccess(rp):
        ff.append(n.F("ONX-055", "", disp + "/.htaccess missing or without deny rule", file=disp))
    return ff

# ── checks: logging ────────────────────

def check_logging(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    ll = as_int(n.get("loglevel"))
    if ll == 0:
        ff.append(n.F("ONX-060", "loglevel", "loglevel => 0 (debug)"))
    lt = str(n.get("log_type", "file") or "file").lower()
    lf = n.get("logfile")
    wr = n.webroot()
    if lt == "file" and isinstance(lf, str) and lf:
        if wr and is_inside(lf, wr) and not is_inside(lf, str(n.get("datadirectory") or "/nonexistent-onx")):
            ff.append(n.F("ONX-061", "logfile", "logfile '" + lf + "' inside webroot " + wr))
        elif wr and is_inside(lf, wr):
            ff.append(n.F("ONX-061", "logfile", "logfile '" + lf + "' inside webroot (via data dir) " + wr,
                          severity="medium"))
        rp = n.ctx.real(lf)
        if CONFIG.get("check_perms", True) and rp.is_file() and _bits(rp, stat.S_IROTH):
            ff.append(n.F("ONX-062", "logfile", n.disp(rp) + " mode " + mode_str(rp)))
    if n.has("logfilemode"):
        lm = as_int(n.get("logfilemode"))
        if lm is not None and lm & 0o004:
            ff.append(n.F("ONX-062", "logfilemode", "logfilemode = " + oct(lm), severity="medium"))
    if lt == "errorlog":
        ff.append(n.F("ONX-063", "log_type", "log_type => 'errorlog'"))
    if n.have_apps and n.app_on("admin_audit") is False:
        ff.append(n.F("ONX-064", "", "admin_audit is not enabled",
                      file=n.disp(n.app_files[0]) if n.app_files else n.display))
    return ff

# ── checks: network / ssrf / app store ────────────────────

def check_network(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if tb(n.get("allow_local_remote_servers", False)) is True:
        ff.append(n.F("ONX-070", "allow_local_remote_servers", _ev("allow_local_remote_servers", True)))
    store_on = tb(n.get("appstoreenabled", True)) is not False
    url = n.get("appstoreurl")
    if store_on and isinstance(url, str) and url:
        sp = urlsplit(url)
        host = (sp.hostname or "").lower()
        if sp.scheme == "http":
            ff.append(n.F("ONX-072", "appstoreurl", "appstoreurl => '" + url + "'"))
        if host not in _OFFICIAL_APPSTORE_HOSTS:
            ff.append(n.F("ONX-071", "appstoreurl", "appstoreurl host '" + host + "' (appstoreenabled on)"))
    if tb(n.get("check_for_working_wellknown_setup", True)) is False:
        ff.append(n.F("ONX-073", "check_for_working_wellknown_setup",
                      _ev("check_for_working_wellknown_setup", False)))
    if tb(n.get("appstore.experimental.enabled", False)) is True:
        ff.append(n.F("ONX-075", "appstore.experimental.enabled", _ev("appstore.experimental.enabled", True)))
    if tb(n.get("sharing.federation.allowSelfSignedCertificates", False)) is True:
        ff.append(n.F("ONX-074", "sharing.federation.allowSelfSignedCertificates",
                      _ev("sharing.federation.allowSelfSignedCertificates", True)))
    return ff

# ── checks: sharing ────────────────────

def _yes(v: Any) -> bool:
    return str(v).strip().lower() in ("yes", "true", "1")

def check_sharing(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if tb(n.get("sharing.enable_share_mail", True)) is not False and (n.has("sharing.enable_share_mail") or
                                                                       n.app_on("sharebymail")):
        ff.append(n.F("ONX-083", "sharing.enable_share_mail", "sharing.enable_share_mail " +
                      ("=> true" if n.has("sharing.enable_share_mail") else "default true, sharebymail enabled")))
    sf = n.get("share_folder")
    if n.config_files and (sf is None or str(sf).strip() in ("/", "")):
        ff.append(n.F("ONX-084", "share_folder", "share_folder " + ("=> '/'" if sf is not None else "not set (default '/')")))
    if n.config_files and tb(n.get("sharing.force_share_accept", False)) is not True:
        ff.append(n.F("ONX-086", "sharing.force_share_accept", "sharing.force_share_accept not true"))
    if not n.have_occ:
        return ff
    core = n.occ_apps.get("core", {})
    occf = n.disp(n.occ_files[0])
    links_on = str(core.get("shareapi_allow_links", "yes")).lower() != "no"
    if links_on:
        if not _yes(core.get("shareapi_enforce_links_password", "no")):
            ff.append(n.F("ONX-080", "", "core.shareapi_enforce_links_password = " +
                          str(core.get("shareapi_enforce_links_password", "<unset: no>")), file=occf))
        if not (_yes(core.get("shareapi_default_expire_date", "no")) and
                _yes(core.get("shareapi_enforce_expire_date", "no"))):
            ff.append(n.F("ONX-081", "", "shareapi_default_expire_date=" +
                          str(core.get("shareapi_default_expire_date", "<unset>")) + ", shareapi_enforce_expire_date=" +
                          str(core.get("shareapi_enforce_expire_date", "<unset>")), file=occf))
        days = as_int(core.get("shareapi_expire_after_n_days"))
        if days is not None and days > 30 and _yes(core.get("shareapi_enforce_expire_date", "no")):
            ff.append(n.F("ONX-081", "", "shareapi_expire_after_n_days = " + str(days), file=occf,
                          title="Public link expiry window is long"))
        if str(core.get("shareapi_allow_public_upload", "yes")).lower() != "no":
            ff.append(n.F("ONX-082", "", "core.shareapi_allow_public_upload = " +
                          str(core.get("shareapi_allow_public_upload", "<unset: yes>")), file=occf))
    if str(core.get("shareapi_allow_share_dialog_user_enumeration", "yes")).lower() != "no" and \
            not _yes(core.get("shareapi_restrict_user_enumeration_to_group", "no")) and \
            not _yes(core.get("shareapi_restrict_user_enumeration_to_phone", "no")):
        ff.append(n.F("ONX-085", "", "user enumeration in share dialog unrestricted", file=occf))
    fed = n.occ_apps.get("files_sharing", {})
    fe = n.occ_apps.get("federatedfilesharing", {})
    if _yes(fe.get("federatedTrustedShareAutoAccept", "no")) or _yes(fed.get("lookupServerUploadEnabled", "no")):
        ff.append(n.F("ONX-120", "", "federatedTrustedShareAutoAccept=" +
                      str(fe.get("federatedTrustedShareAutoAccept", "-")) + ", lookupServerUploadEnabled=" +
                      str(fed.get("lookupServerUploadEnabled", "-")), file=occf))
    return ff

# ── checks: cache / locking / redis ────────────────────

def check_cache(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not n.config_files and not n.have_occ:
        return ff
    if not n.has("memcache.local"):
        ff.append(n.F("ONX-090", "", "memcache.local not set"))
    if not n.has("memcache.locking") and tb(n.get("filelocking.enabled", True)) is not False:
        ff.append(n.F("ONX-093", "", "memcache.locking not set"))
    if tb(n.get("filelocking.enabled", True)) is False:
        ff.append(n.F("ONX-094", "filelocking.enabled", _ev("filelocking.enabled", False)))
    uses_redis = any("redis" in str(n.get(k, "")).lower() for k in ("memcache.local", "memcache.distributed",
                                                                   "memcache.locking"))
    for key in ("redis", "redis.cluster"):
        r = n.get(key)
        if not isinstance(r, dict):
            continue
        pw = r.get("password")
        host = str(r.get("host", "") or "")
        seeds = as_list(r.get("seeds"))
        if pw is None or pw == "":
            sev = "medium" if (uses_redis or True) else "low"
            ff.append(n.F("ONX-091", key, key + " host '" + (host or ", ".join(str(s) for s in seeds)[:60]) +
                          "' without password", severity="low" if host.startswith("/") else sev))
        elif isinstance(pw, str):
            why = secret_weakness(pw, 16)
            if why:
                ff.append(n.F("ONX-095", key, key + ".password = " + mask_secret(pw) + " — " + why))
        hosts = [host] if host else [str(s) for s in seeds]
        remote = [h for h in hosts if h and not is_local_host(h)]
        if remote and not r.get("ssl_context") and not str(host).startswith("tls://"):
            ff.append(n.F("ONX-092", key, key + " → " + ", ".join(remote)[:80] + " without ssl_context"))
    return ff

# ── checks: mail ────────────────────

def check_mail(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    mode = str(n.get("mail_smtpmode", "") or "").lower()
    if mode == "smtp":
        host = str(n.get("mail_smtphost", "") or "")
        sec = str(n.get("mail_smtpsecure", "") or "").strip().lower()
        if not sec and not is_local_host(host):
            auth = tb(n.get("mail_smtpauth", False))
            ff.append(n.F("ONX-100", "mail_smtpsecure" if n.has("mail_smtpsecure") else "mail_smtpmode",
                          "mail_smtpsecure empty, host '" + host + "', port " + str(n.get("mail_smtpport", 25)) +
                          (", SMTP AUTH on" if auth else ""), severity="medium" if auth else "low"))
        so = n.get("mail_smtpstreamoptions")
        if isinstance(so, dict):
            ssl = so.get("ssl") if isinstance(so.get("ssl"), dict) else so
            off = [k for k in ("verify_peer", "verify_peer_name") if tb(ssl.get(k)) is False]
            if tb(ssl.get("allow_self_signed")) is True:
                off.append("allow_self_signed=true")
            if off:
                ff.append(n.F("ONX-101", "mail_smtpstreamoptions", "mail_smtpstreamoptions: " + ", ".join(off)))
    elif mode in ("sendmail", "qmail"):
        ff.append(n.F("ONX-102", "mail_smtpmode", "mail_smtpmode => '" + mode + "'"))
    return ff

# ── checks: apps / integrity ────────────────────

def check_apps(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    appf = n.disp(n.app_files[0]) if n.app_files else (n.disp(n.occ_files[0]) if n.occ_files else n.display)
    ext_on = n.app_on("files_external")
    allow_local = tb(n.get("files_external_allow_create_new_local", False))
    if allow_local is True and ext_on is not False:
        ff.append(n.F("ONX-110", "files_external_allow_create_new_local",
                      "files_external_allow_create_new_local => true" +
                      (", files_external enabled" if ext_on else "")))
    elif ext_on:
        ff.append(n.F("ONX-111", "", "files_external enabled", file=appf))
    if ext_on and _yes(n.app("files_external", "allow_user_mounting", "no")):
        ff.append(n.F("ONX-115", "", "files_external.allow_user_mounting = yes",
                      file=n.disp(n.occ_files[0]) if n.occ_files else appf))
    for app, rid in _RISKY_APPS.items():
        if n.app_on(app):
            ff.append(n.F(rid, "", app + " " + n.apps_enabled.get(app, "") + " enabled", file=appf))
    if tb(n.get("integrity.check.disabled", False)) is True:
        ff.append(n.F("ONX-114", "integrity.check.disabled", _ev("integrity.check.disabled", True)))
    if n.have_occ:
        mode = str(n.app("core", "backgroundjobs_mode", "ajax")).lower()
        if mode == "ajax":
            ff.append(n.F("ONX-116", "", "core.backgroundjobs_mode = " + mode, file=n.disp(n.occ_files[0])))
    enc_on: Optional[bool] = None
    if n.have_occ:
        enc_on = _yes(n.app("core", "encryption_enabled", "no"))
    if n.have_apps and n.app_on("encryption") is False:
        enc_on = False if enc_on is None else enc_on and False
    if enc_on is False or (enc_on is None and (n.have_apps or n.have_occ)):
        if ext_on or isinstance(n.get("objectstore"), dict):
            ff.append(n.F("ONX-117", "", "encryption disabled; external/object storage in use", file=appf))
        else:
            ff.append(n.F("ONX-118", "", "server-side encryption disabled", file=appf))
    prov = [str(x) for x in as_list(n.get("enabledPreviewProviders"))]
    svg = [p for p in prov if p.lower().rstrip("\\").endswith("svg")]
    if svg and tb(n.get("enable_previews", True)) is not False:
        ff.append(n.F("ONX-119", "enabledPreviewProviders", "enabledPreviewProviders includes " + svg[0]))
    return ff

# ── checks: webroot .htaccess / .user.ini ────────────────────


def check_webroot(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    rb = n.get("htaccess.RewriteBase")
    if isinstance(rb, str) and rb and not rb.startswith("/"):
        ff.append(n.F("ONX-132", "htaccess.RewriteBase", "htaccess.RewriteBase => '" + rb + "' (no leading '/')"))
    if tb(n.get("htaccess.IgnoreFrontController", False)) is True:
        ff.append(n.F("ONX-134", "htaccess.IgnoreFrontController", _ev("htaccess.IgnoreFrontController", True)))
    if n.install is None or not n.install.is_dir():
        return ff
    ht = n.install / ".htaccess"
    disp = n.disp(ht)
    text = _read(ht)
    if text is None:
        ff.append(n.F("ONX-130", "", disp + " not found", file=disp))
    else:
        low = text.lower()
        if "x-content-type-options" not in low and "#### do not change this line ####" not in low and \
                "<ifmodule mod_headers.c>" not in low:
            ff.append(n.F("ONX-131", "", disp + " has no Nextcloud header/deny block", file=disp))
        if isinstance(rb, str) and rb and "rewritebase" not in low:
            ff.append(n.F("ONX-132", "htaccess.RewriteBase", "htaccess.RewriteBase set but " + disp +
                          " has no generated RewriteBase (run occ maintenance:update:htaccess)"))
        m = re.search(r"^\s*RewriteBase\s+(\S+)", text, re.M | re.I)
        if m and isinstance(rb, str) and rb and m.group(1).rstrip("/") != rb.rstrip("/"):
            ff.append(n.F("ONX-132", "", "RewriteBase " + m.group(1) + " in .htaccess ≠ config '" + rb + "'",
                          file=disp, line=text[:m.start()].count("\n") + 1))
        if CONFIG.get("check_perms", True) and _bits(ht, stat.S_IWOTH):
            ff.append(n.F("ONX-133", "", disp + " mode " + mode_str(ht), file=disp))
    ui = n.install / ".user.ini"
    if ui.is_file():
        if CONFIG.get("check_perms", True) and _bits(ui, stat.S_IWOTH):
            ff.append(n.F("ONX-133", "", n.disp(ui) + " mode " + mode_str(ui), file=n.disp(ui)))
    else:
        ff.append(n.F("ONX-136", "", n.disp(ui) + " not found", file=n.disp(ui)))
    cdir = n.install / "config"
    if cdir.is_dir() and text is not None and not _deny_htaccess(cdir):
        ff.append(n.F("ONX-135", "", n.disp(cdir) + "/.htaccess missing or without deny", file=n.disp(cdir)))
    return ff

# ── checks: file permissions ────────────────────

def check_perms(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    for p in n.config_files:
        m = file_mode(p)
        if m is None:
            continue
        d = n.disp(p)
        ev = d + " mode " + mode_str(p)
        if m & stat.S_IWOTH:
            ff.append(n.F("ONX-141", "", ev, file=d))
        elif m & stat.S_IROTH:
            ff.append(n.F("ONX-140", "", ev, file=d))
        elif m & stat.S_IWGRP:
            ff.append(n.F("ONX-143", "", ev, file=d))
        elif m not in (0o640, 0o600, 0o440, 0o400):
            ff.append(n.F("ONX-142", "", ev + " (expected 0640)", file=d))
    cp = n.config_path()
    if cp is not None and _bits(cp.parent, stat.S_IWOTH):
        ff.append(n.F("ONX-144", "", n.disp(cp.parent) + " mode " + mode_str(cp.parent), file=n.disp(cp.parent)))
    return ff

# ── checks: version / hygiene ────────────────────

def check_version(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    raw = n.get("version")
    v = parse_version(raw)
    if not v:
        return ff
    vs = ".".join(str(x) for x in v)
    if n.product == "owncloud" or (v[0] == 10 and n.product != "nextcloud") or (v[0] == 10 and "forcessl" in n.data):
        n.product = "owncloud"
        ff.append(n.F("ONX-151", "version", "ownCloud " + vs))
    else:
        floor = int(CONFIG.get("min_supported_major", 31))
        if v[0] < floor:
            ff.append(n.F("ONX-150", "version", "Nextcloud " + vs + " < oldest supported major " + str(floor)))
    for prod, rx, note in _CRITICAL_VERSIONS:
        if prod == n.product and re.match(rx, vs + "."):
            ff.append(n.F("ONX-152", "version", vs + " — " + note))
    return ff

def check_hygiene(n: Instance) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d, msg, ln in n.parse_errors:
        ff.append(finding("ONX-196", evidence=msg, file=d, line=ln))
    for d, fn, ln in n.suspicious:
        ff.append(finding("ONX-196", evidence="call to " + fn + "()", file=d, line=ln,
                          severity="high" if fn.lower() in _DANGEROUS_IDS else "medium"))
    for d, k, src, ln in n.dynamic[:12]:
        if src == "masked-by-occ":
            continue
        ff.append(finding("ONX-195", evidence=k + " = " + src[:80], file=d, line=ln))
    for k in n.data:
        if k in _SECURITY_KEYS or n.where.get(k, ("", 0))[0] not in [n.disp(p) for p in n.config_files]:
            continue
        c = closest_key(k, _SECURITY_KEYS)
        if c:
            f, ln = n.loc(k)
            ff.append(finding("ONX-194", evidence="'" + k + "' — did you mean '" + c + "'?", file=f, line=ln))
    return ff

# ══ SUMMARY ═════════════════════════════════════════════════════

def instance_summary(n: Instance) -> Dict[str, Any]:
    def g(k: str, d: str = "-") -> str:
        v = n.get(k)
        if v is None:
            return d
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (list, dict)):
            return ", ".join(str(x) for x in as_list(v))[:70]
        return str(v)[:70]
    s: Dict[str, Any] = {"role": PRODUCTS.get(n.product, n.product) + " " + g("version", "?")}
    s["webroot"] = n.webroot() or "-"
    s["datadirectory"] = g("datadirectory", "(default)")
    s["trusted_domains"] = g("trusted_domains")
    s["overwriteprotocol"] = g("overwriteprotocol")
    s["dbtype"] = g("dbtype")
    s["debug"] = g("debug", "false")
    s["loglevel"] = g("loglevel", "2")
    s["bruteforce"] = "disabled" if tb(n.get("auth.bruteforce.protection.enabled", True)) is False else "enabled"
    s["secrets"] = "inline (masked)" if any(isinstance(n.get(k), str) and n.get(k)
                                            for k in ("secret", "dbpassword", "mail_smtppassword")) else "-"
    s["sources"] = str(len(n.config_files)) + " config, " + str(len(n.occ_files)) + " occ, " + \
        str(len(n.app_files)) + " app-list"
    if n.have_apps:
        s["apps_enabled"] = str(len(n.apps_enabled))
    return s
