# Radware CWAAP Audit Log Collector for Splunk

Source code of the Splunk add-on **Radware CWAAP Audit Log Collector** ([Splunkbase app 9741](https://splunkbase.splunk.com/app/9741)).

The add-on collects the Radware Cloud WAAP portal audit log through the Radware Cloud API. It indexes one JSON event per record, with sourcetype `radware:cwaap:audit`.

It collects the audit log only. Security events (WAF and WebDDoS), access logs and bot events come from CWAAP Log Exporter.

Current version: **1.0.0**. The add-on documentation and release notes are in [package/README.txt](package/README.txt).

## What it collects

The add-on calls `POST https://api.radwarecloud.app/v1/userActivityLogs/reports/`.

The API returns Application Protection activity, such as changes to applications, CDN and API protection settings. Console logins and API key changes are not available through the API, so the add-on cannot collect them. The API keeps 100 days of history.

## Install and configure

1. Install the add-on from Splunkbase, or upload the package from the [Releases](https://github.com/SeanGit95/Radware-CWAAP-Splunk-Audit-Log-Collector/releases) page.
2. In the add-on, open **Inputs** and create an input:
   - **Application Protection ID**: in the Cloud portal, Accounts > API Keys > Account ID Details.
   - **API Key**: created under Accounts > API Keys. Splunk stores it encrypted.
   - **Interval**: 300 seconds is recommended.
   - **Index**.
   - **Initial look-back**: the history collected on the first run, in minutes. The default is 1440 (one day).
   - **Maximum catch-up**: how far back the input catches up after an outage, in minutes. The default is 1440.
3. Optional: set a proxy and the log level under **Configuration**.

If the Radware CWAAP Event Collector (Splunkbase 7857) also collects the audit log, disable its audit input. Otherwise the same records are indexed twice.

## Repository layout

- `globalConfig.json`: the UCC configuration (inputs, configuration pages, version).
- `package/`: the add-on source. The collector is `package/bin/input_module_cwaap_audit.py`. `package/bin/cwaap_audit_helper.py` connects it to the UCC framework.
- `build.py`: builds, cleans, packages and inspects the add-on.
- `pip-constraint.txt`: keeps pip at 25.2 and pins the libraries to the versions shipped in 1.0.0.
- `tests/`: offline tests against a mocked API.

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
```

## For developers

Start with [CLAUDE.md](CLAUDE.md). It points to the development guide, the tested API behaviour and the known issues in [docs/](docs/).

## License

MIT. See [LICENSE](LICENSE).
