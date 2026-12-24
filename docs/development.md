# Development guide

## What the add-on does

Every interval (300 seconds is recommended), each input calls one of the two audit endpoints of the Radware Cloud API for the time since its last run. It writes one JSON event per audit record and saves its position in the Splunk KV store.

An input with a Unified Account ID reads the portal audit log (`auditmessages`, added in 1.1.0). An input with only an Application Protection ID reads the Application Protection activity log (`userActivityLogs`), as 1.0.0 did. `collect_events()` chooses; the two paths are `_collect_portal()` and `_collect_activity()`.

The add-on is built with the Splunk UCC framework (ucc-gen 6.6.0). UCC generates the UI, the REST handlers and the modular input wrapper from `globalConfig.json`. The collection logic is ours and lives in two files.

## Code map

| File | What it holds |
|---|---|
| `globalConfig.json` | UCC definition: the input `cwaap_audit` and its fields, the Proxy and Logging tabs, the version (`meta.version`). |
| `package/bin/input_module_cwaap_audit.py` | The collector. No Splunk imports, so the offline tests can load it directly. |
| `package/bin/cwaap_audit_helper.py` | The adapter between UCC and the collector: reads input settings and the encrypted API key, proxy settings, KV store checkpoints, HTTP with the proxy, event writing. `stream_events()` runs `collect_events()` once per input. |
| `package/default/props.conf` | Sourcetype `radware:cwaap:audit`: JSON field extraction at search time (`KV_MODE = json`), the `activity` and `event_type` fields, and aliases for the field names of the legacy Radware CWAF Event Collector (Splunkbase 5281). The event time is set by the collector, not by props. |
| `package/default/collections.conf` | The KV store collection for checkpoints. |
| `package/lib/requirements.txt` | Libraries that ucc-gen installs into `lib/`. |
| `package/README.txt` | User documentation and release notes, shipped in the package. |
| `build.py` | Build, clean, package, AppInspect. |
| `tests/test_audit_collector.py` | The 52 offline checks of 1.0.0, unchanged, against a mocked API. |
| `tests/test_portal_audit.py` | 157 offline checks added in 1.1.0: the portal audit log against a simulated API and a simulated clock, the fixes to the activity-log path, input validation. |

## How an activity-log run works (`_collect_activity`)

1. Read the settings. `page_size` (200), `request_timeout` (30 s) and `backfill_chunk_minutes` (1440) are read by the code but are not in the UI.
2. Check the Application Protection ID. A value that is not a UUID logs a warning, because the API answers HTTP 401 to a wrong context.
3. Load the checkpoint. The start time is:
   - the checkpoint time, if there is one (inclusive, records already seen at that exact time are skipped by ID),
   - otherwise now minus the initial look-back (default 1440 minutes),
   - otherwise now minus one interval, if the look-back is 0.
4. Clamp the start time to the maximum catch-up (default 1440 minutes) and to the API's 100 days of history.
5. Read one-day slices, in pages of 200, oldest first (`order ASC` on `startDate`). A page shorter than the page size ends the slice.
6. Skip records already indexed: older than the checkpoint, or at the checkpoint time with an ID in the checkpoint's ID list. The ID is `trackingId`, then `id`, then a SHA-1 of the record.
7. Write each new record as an event with `_time` = `startDate`.
8. Save the checkpoint after every page and at the end.
9. If a request fails after the retries (see below), the run stops. It saves the checkpoint and logs an error. The next run resumes from that checkpoint, so nothing is skipped.

Retries in `_post()`, for both endpoints: HTTP 429, and HTTP 400 with `E0000047` or "exceeded rate limit" in the body, wait for `Retry-After` (default 60 s) and try again. HTTP 5xx and network errors retry three times with backoff (2, 4, 8 s). Any other HTTP 400, and 401, 403 and 404, stop the run at once.

Before either path starts, `collect_events()` writes a test record to the KV store (`<input name>:kv_probe`). If the store cannot be written or read, the run stops with an error before any request and any event.

## How a portal audit run works (`_collect_portal`)

The API facts behind this design are in `docs/radware-api.md`.

1. Load the state (see "Checkpoint"). Without state this is a first run: the start is now minus the initial look-back, and the state is saved at once, so a first run that fails is continued from the same start.
2. With state, the start is the end of the last read minus the reconcile window (default one day), never before the start of the look-back. After an outage longer than the maximum catch-up, the start is now minus the maximum catch-up and a warning is logged. The catch-up limit is never smaller than two intervals, and it does not apply until the look-back was read to the end once.
3. Read from the start to now plus one day (a clock behind the API's must not hide the newest records), in one-week slices. Each slice is one query: a `modifiedTimestamp` range, sorted on `modifiedTimestamp` ascending, pages of 500 by record ID until `hasNext` is false. An HTTP 200 answer without a `documents` list and a `pageDescriptor` object is a failed request, not an empty period. When the API returns fewer records than the `total` it announces, the slice is read again, three times at most, and the passes are merged.
4. Skip the records already indexed. A record is remembered by the key `<_id>|<modifiedTimestamp>`.
5. Write each new record as an event with `_time` = `modifiedTimestamp` and source `radware:cwaap:audit:portal`, oldest first.
6. Save the state after every 200 events and after every slice. Keys older than the reconcile window are dropped. When more than 50,000 keys remain, the oldest are dropped and `floor_ms` moves up to the same point, so the next runs do not read those records again: the window gets shorter, nothing is indexed twice.
7. If a request fails after the retries, the run stops and logs an error. The next run continues from the last saved state.

Why every run reads the last day again: a record can appear in the API hours after the time it carries, and neither time field is a safe "newer than" cursor. Reading a window again and skipping by key finds late records without indexing anything twice.

## Checkpoint

KV collection: `TA_radware_cwaap_audit_collector_checkpointer`. The input name in the keys is the stanza name without the `cwaap_audit://` prefix.

| Key | Used by | Value (JSON) |
|---|---|---|
| `<input name>:audit:last_ts` | activity log (1.0.0) | `{"ts": <newest startDate in ms>, "ids": [<IDs seen at that time>]}`, at most 5000 IDs. A bare number (older format) is read as `{"ts": n, "ids": []}`. |
| `<input name>:audit:read_ts` | activity log (1.1.0) | `{"ts": <start time of the last complete run in ms>}`. Used only to choose the log message after a quiet period. It never changes what is read. |
| `<input name>:portal:state` | portal audit log (1.1.0) | `{"v": 1, "read_ms": <end of the last read>, "floor_ms": <start of the look-back, or of the catch-up after an outage>, "init_done": <look-back read to the end>, "keys": {"<_id>|<modifiedTimestamp>": <ms>}}`, at most 50,000 keys. |
| `<input name>:kv_probe` | both (1.1.0) | `{"ts": <ms>}`. Written at the start of every run to prove the store works. |

To make a portal input start over from its initial look-back, delete its `portal:state` record.

## Compatibility contract

Do not change these without a migration, or upgrades lose the checkpoint or index records twice:

- App folder and ID `TA-radware-cwaap-audit-collector`, REST root `TA_radware_cwaap_audit_collector`.
- Input scheme `cwaap_audit` and the input field names in `globalConfig.json`.
- The KV collection name, the checkpoint key and the value format.
- Sourcetype `radware:cwaap:audit` for every event. Source `radware:cwaap:audit` for activity-log events and `radware:cwaap:audit:portal` for portal audit events. The JSON event body (the API record as is), and the 5281 field names (`FIELDALIAS-legacy_5281` and the `EVAL-` fields in `props.conf`).
- The 7857 add-on writes its audit records with the same sourcetype and field names, so searches work with either add-on.

## Library pins and why

- `solnlib>=6,<7`: solnlib 7 pulls grpcio and OpenTelemetry, which are compiled. The package must stay pure Python.
- `requests>=2.32.4,<2.33`: requests 2.33 uses Python 3.10 syntax. Splunk 9.x and 10.0 run add-ons on Python 3.9.
- `charset_normalizer` is built from source (`--no-binary`) to avoid platform wheels.
- `build.py` removes `__pycache__`, `*.pyc`, `lib/bin` and `lib/Scripts`, and prints any platform binary left.
- `pip-constraint.txt` pins every library to the version shipped in 1.0.0, so a new build gets the same `lib/`. Update it on purpose when you upgrade a library, then rerun AppInspect and the lab tests.

## Build

See README.md for the virtual environment. Use Python 3.12 for it (splunk-appinspect would not install on Python 3.14 at the time of 1.0.0). ucc-gen 6.6.0 upgrades pip first and fails with pip 26, so `build.py` sets `PIP_CONSTRAINT` to `pip-constraint.txt`.

The 1.0.0 package passed AppInspect with 0 failures, 0 errors and 0 future failures in both the precert run and the cloud-tag run. The warnings (18 precert, 15 cloud) come from the UCC framework files and are the same as in the 7857 add-on.

The 1.1.0 package also has 0 failures, 0 errors and 0 future failures in both runs (splunk-appinspect 4.4.1). Its warnings (16 precert, 14 cloud) are the same checks as for a 1.0.0 package built from the 1.0.0 source (commit 2a530d5) with the same tools on the same day.

## Tests

```
python tests/test_audit_collector.py
python tests/test_portal_audit.py
```

A third script runs the 1.0.0 collector and the current one side by side on the activity-log path and compares events and requests run by run. It needs the 1.0.0 module:

```
git show 2a530d5:package/bin/input_module_cwaap_audit.py > /tmp/old/input_module_cwaap_audit.py
python tests/compare_with_1_0_0.py /tmp/old/input_module_cwaap_audit.py
```

The two test files load `package/bin/input_module_cwaap_audit.py` with a fake helper and a mocked API. `test_portal_audit.py` also replaces the clock, so it can run the collector hundreds of times "five minutes apart" with records that arrive late and an API or a KV store that fails. Set `COLLECTOR_MODULE_PATH` to test another copy, for example the built one in `output/TA-radware-cwaap-audit-collector/bin/`.

Add a test for every bug you fix. Where it helps, also run the old code as a control so the test shows the old failure and the fix.

## Lab test in a real Splunk

Offline tests do not prove API behaviour. Before a release, run the package in a real Splunk against a real account:

1. Start Splunk in Docker, for example the `splunk/splunk:9.4` image (also test the newest supported version).
2. Install the package with `splunk install app <package>.tar.gz`, or upgrade over the previous release with `splunk install app <package>.tar.gz -update 1`.
3. Create an input with a test API key. The key must stay outside the repo.
4. Check the events: `index=<index> sourcetype=radware:cwaap:audit | stats count by activity`, and compare with the audit records the API returns for the same window.
5. Check the add-on log: `index=_internal source=*ta_radware_cwaap_audit_collector*`. The file is `$SPLUNK_HOME/var/log/splunk/ta_radware_cwaap_audit_collector_cwaap_audit.log`.
6. For an upgrade, check that the input, the encrypted key and the checkpoint survive, and that no record is indexed twice.

Docker tips:

- Stop Splunk with `docker stop -t 300`. A quick `docker restart` can leave the KV store (mongod) broken.
- Read files in the container as the splunk user: `docker exec -u splunk <container> ...`.

## Release checklist

1. Change the version in `globalConfig.json` (`meta.version`) and in `USER_AGENT` in `input_module_cwaap_audit.py`. ucc-gen writes the version into `app.manifest` and `app.conf`.
2. Add the release notes at the top of the "Release notes" section in `package/README.txt`.
3. Run the offline tests (both files).
4. Build with AppInspect. There must be 0 failures, 0 errors and 0 future failures in both reports.
5. Run the lab test: a fresh install and an upgrade over the previous release.
6. The Splunkbase app owner uploads the package as a new release of app 9741, with Splunk compatibility 9.3 to 10.5 (or what was tested). Wait for the Splunk Cloud vetting (Victoria and Classic "Approved"), then make the release Visible and the Default.
7. Tag the commit `vX.Y.Z` and create a GitHub release with the same package and its SHA-256.

Splunkbase editor tip: the description editors auto-continue a typed `- ` list. In source mode type only the first `- `, and add a blank line after the list yourself.
