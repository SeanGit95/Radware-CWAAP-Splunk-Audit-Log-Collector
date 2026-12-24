# Radware CWAAP Audit Log Collector: notes for developers and coding agents

This repo is the source of the Splunk add-on **Radware CWAAP Audit Log Collector** (Splunkbase app 9741, version 1.1.0). It reads the audit log of a Radware Cloud account from the Radware Cloud API and indexes it in Splunk. With a Unified Account ID it reads the complete portal audit log (`auditmessages` endpoint); with only an Application Protection ID it reads the Application Protection activity log, as 1.0.0 did.

The sibling add-on **Radware CWAAP Event Collector** (Splunkbase app 7857) collects WAF and WebDDoS security events with the same design. Its source is at https://github.com/rdwr-seanr/Radware-CWAAP-Splunk-Event-Collector. Its 1.0.5 release fixed six data-loss bugs, and some of them also apply here (see `docs/known-issues.md`).

## Read these first

1. `docs/development.md`: the code, the checkpoint, the compatibility rules, build, tests, lab tests and the release checklist.
2. `docs/radware-api.md`: what the Radware Cloud API really does, as tested against live accounts.
3. `docs/known-issues.md`: what 1.1.0 fixed, the known limits and the open questions.
4. `docs/verification-1.1.0.md`: what was run to verify 1.1.0 and what was not.
5. `package/README.txt`: the user documentation shipped inside the add-on.

## Rules

- This repo is public. Never commit API keys, account IDs, customer names, customer data or internal addresses. Keep test keys outside the repo.
- Keep the compatibility contract in `docs/development.md` (app ID, input scheme, KV collection, checkpoint key and format, sourcetype, field aliases). Breaking it makes upgrades lose the checkpoint or index records twice.
- Prove every behaviour before you ship it or write it in the docs: an offline test for the logic, and a run in a real Splunk against the real API for anything about the API. Note in the docs what was tested and what was only read from the code.
- Keep the package pure Python. Platform binaries fail Splunk Cloud vetting, and the package must run on Linux and Windows Splunk.
- The add-on runs on Python 3.9 (Splunk 9.3 to 10.x). Do not use newer syntax or libraries that need Python 3.10.
- Run `python tests/test_audit_collector.py`, `python tests/test_portal_audit.py` and `python tests/test_props.py` before every commit. All checks must pass.

## Quick commands

```
python tests/test_audit_collector.py          # offline tests of the 1.0.0 behaviour, no network
python tests/test_portal_audit.py             # offline tests added in 1.1.0, no network
python tests/test_props.py                    # settings in props.conf that fix two bugs seen in Splunk
.venv\Scripts\python build.py                 # build, package and AppInspect (see README.md for the venv)
.venv\Scripts\python build.py --skip-inspect  # faster build without AppInspect
```
