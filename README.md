<h1 align="center">🦉 ONextcloudX</h1>

<p align="center"><b>Offline Nextcloud / ownCloud Configuration Auditor</b><br/>
config.php (safe PHP parse) · trusted domains · HTTPS · auth · secrets · DB · data dir · sharing · apps</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ONextcloudX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only instances you own or are explicitly permitted to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

ONextcloudX audits a Nextcloud or ownCloud instance from its configuration on
disk, strictly read-only. A **safe PHP array-literal parser** reads `config.php`
without ever executing it — dangerous calls (`eval`, `system`, `exec`, …) are
tokenised and flagged, never run — and `occ config:list` dumps and app lists are
parsed too. Checks cover core settings, trusted domains / reverse proxies /
HTTPS, authentication & sessions, secrets, database, data directory, logging,
network / SSRF / app-store, sharing, cache / locking / Redis, mail, apps &
integrity, webroot `.htaccess` / `.user.ini`, file permissions and version
hygiene. Findings map to a CWE and a MITRE ATT&CK technique, are scored into an
A–F grade, and export as TXT / Markdown / JSON / CSV / SARIF.

## 💭 Why I built this

`config.php` is PHP, so you can't safely `include` it to inspect it — and it's
where the whole security posture lives: `trusted_domains => ['*']`,
`overwriteprotocol => http`, a cleartext `dbpassword`, debug on in production. I
wanted a tool that parses it with a real tokenizer (never executing it), checks
every subsystem against the hardening guidance, and produces a graded report
plus the `occ` / permission commands to fix it — all offline.

## ✨ Features

- **Safe PHP parser** — tokenises `config.php` / `$CONFIG` literal, never executes;
  flags embedded dangerous function calls
- Also parses **occ** `config:list` output and the **app list**
- **Checks** — core, trusted domains / proxies / HTTPS, auth & sessions, secrets,
  database, data directory, logging, network / SSRF / app store, sharing,
  cache / Redis, mail, apps & integrity, webroot, permissions, version hygiene
- **Secret masking** with entropy & weakness scoring
- Nextcloud **and** ownCloud, version-aware (critical-version list)
- **Framework mapping** — CWE + MITRE ATT&CK, A–F grade
- `--root`-aware discovery of installs
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened templates** (`--template`), rule catalogue, **self-test** (`--demo`)
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ONextcloudX.git
cd ONextcloudX
pip install .          # installs the `ONextcloudX` command
# or: python3 -m onextcloudx
```

## 🚀 Usage

```bash
ONextcloudX                                        # interactive menu
ONextcloudX --demo                                 # insecure sample instance
ONextcloudX --config /var/www/nextcloud/config/config.php
ONextcloudX --install /var/www/nextcloud           # whole install
ONextcloudX --occ-config dump.txt --app-list apps.txt
ONextcloudX --root ./rootfs --scan --format sarif -o out.sarif --fail-on high
ONextcloudX --template | --explain ONX-001 | --list-rules | --version
```

## 🗂️ Project layout

A Python package (`onextcloudx/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `severity`, `rule_catalogue`,
`knowledge_base`, `context`, `file_helpers`, `secret_helpers`, `php_parser`,
`config_php_io`, `value_helpers`, `instance`, `checks`, `discovery`,
`audit_scoring`, `rendering`, `exports`, `save_clipboard`, `demo_selftest`,
`hardened_templates`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ONextcloudX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
