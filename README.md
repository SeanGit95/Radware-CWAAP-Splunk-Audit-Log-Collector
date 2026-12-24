# Radware CWAAP Audit Log Collector for Splunk

Source code of the Splunk add-on **Radware CWAAP Audit Log Collector** ([Splunkbase app 9741](https://splunkbase.splunk.com/app/9741)).

The add-on collects the audit log of a Radware Cloud account through the Radware Cloud API. It indexes one JSON event per record, with sourcetype `radware:cwaap:audit`.

It collects the audit log only. Security events (WAF and WebDDoS), access logs and bot events come from CWAAP Log Exporter.

Current version: **1.1.0**. The add-on documentation and release notes are in [package/README.txt](package/README.txt).

## What it collects

An input collects one of two logs. The ID you enter decides which.

| ID in the input | Log | Endpoint | Content |
|---|---|---|---|
| **Unified Account ID** (recommended, from 1.1.0) | Portal audit log, the log of the portal's Audit Logs page | `POST /api/sdcc/system/core/analytics/object/auditmessages` | Console logins and logouts, failed logins, user invitations, API key creation, change and deletion, service and account creation, and the configuration changes made in Application Protection and the other services. |
| **Application Protection ID** only (as in 1.0.0) | Application Protection activity log | `POST /v1/userActivityLogs/reports/` | Configuration and policy changes made in Application Protection. No logins and no API key changes. 100 days of history. |

Every record of the Application Protection activity log is also in the portal audit log, so one input with the Unified Account ID is enough. On the account used for the tests (December 2026) the activity log held 153 records and the portal audit log 373: the same 153, plus 170 logins, 13 logouts, 24 API key changes and 13 other system records.

## Install and configure

1. Install the add-on from Splunkbase, or upload the package from the [Releases](https://github.com/rdwr-seanr/Radware-CWAAP-Splunk-Audit-Log-Collector/releases) page.
2. In the add-on, open **Inputs** and create an input:
   - **Unified Account ID**: in the Cloud portal, Accounts > API Keys > Account ID Details (24 characters). With it the input collects the complete portal audit log.
   - **Application Protection ID**: leave empty. Enter it (a UUID, same place in the portal) only to collect the Application Protection activity log alone, without a Unified Account ID.
   - **API Key**: created under Accounts > API Keys. Splunk stores it encrypted.
   - **Interval**: 300 seconds is recommended.
   - **Index**.
   - **Initial look-back**: the history collected on the first run, in minutes. The default is 1440 (one day).
   - **Maximum catch-up**: how far back the input catches up after an outage, in minutes. The default is 1440.
3. Optional: set a proxy and the log level under **Configuration**.

If the Radware CWAAP Event Collector (Splunkbase 7857) also collects the audit log, disable its audit input. Otherwise the same records are indexed twice.

To upgrade from 1.0.0, install 1.1.0 over it. Existing inputs keep working as before. To collect the complete audit log with an existing input, edit it and enter the Unified Account ID. See "Upgrade from 1.0.0" in [package/README.txt](package/README.txt).

## Repository layout

- `globalConfig.json`: the UCC configuration (inputs, configuration pages, version).
- `package/`: the add-on source. The collector is `package/bin/input_module_cwaap_audit.py`. `package/bin/cwaap_audit_helper.py` connects it to the UCC framework.
- `build.py`: builds, cleans, packages and inspects the add-on.
- `pip-constraint.txt`: keeps pip at 25.2 and pins the libraries to the versions shipped in 1.0.0.
- `tests/`: offline tests against a simulated API. `test_audit_collector.py` holds the 52 checks of 1.0.0, unchanged. `test_portal_audit.py` holds the 157 checks added in 1.1.0. `test_props.py` checks two settings in `props.conf`. `compare_with_1_0_0.py` runs the 1.0.0 collector and this one side by side.

## Build

You need a Python 3.12 virtual environment with `splunk-add-on-ucc-framework` 6.6.0 and `splunk-appinspect`. By default `build.py` uses `.venv` next to it. Set `UCC_VENV` to use another one.

ucc-gen 6.6.0 upgrades pip before it installs the libraries, and it fails with pip 26. `build.py` therefore sets `PIP_CONSTRAINT` to `pip-constraint.txt`.

Windows (PowerShell):

```
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install pip==25.2 splunk-add-on-ucc-framework==6.6.0 splunk-appinspect
.venv\Scripts\python build.py
```

Linux or macOS:

```
python3.12 -m venv .venv
.venv/bin/python -m pip install pip==25.2 splunk-add-on-ucc-framework==6.6.0 splunk-appinspect
.venv/bin/python build.py
```

The package is written to `dist/`, with the AppInspect reports next to it. Add `--skip-inspect` to skip AppInspect.

## Tests

The tests use a mocked API and no network.

```
python tests/test_audit_collector.py
python tests/test_portal_audit.py
python tests/test_props.py
```

What was run for 1.1.0, and what was not, is in [docs/verification-1.1.0.md](docs/verification-1.1.0.md).

## For developers

Start with [CLAUDE.md](CLAUDE.md). It points to the development guide, the tested API behaviour and the known issues in [docs/](docs/).

## License

MIT. See [LICENSE](LICENSE).
