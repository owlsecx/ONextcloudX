# ONextcloudX — Offline Nextcloud / ownCloud Configuration Auditor
# Audits a Nextcloud or ownCloud instance off disk and read-only. A
# safe PHP array-literal parser reads config.php without executing it
# (dangerous calls are flagged, never run); occ config dumps and app
# lists are also parsed. Checks cover core settings, trusted domains /
# proxies / HTTPS, auth & sessions, secrets, database, data directory,
# logging, network / SSRF / app store, sharing, cache / Redis, mail,
# apps & integrity, webroot .htaccess / .user.ini, file permissions and
# version hygiene — mapping findings to CWE and MITRE ATT&CK with a
# score, an A–F grade, hardened templates and TXT / MD / JSON / CSV /
# SARIF export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
