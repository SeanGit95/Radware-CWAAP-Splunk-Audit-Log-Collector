# Verification record for 1.1.0

What was run to verify 1.1.0, with the results, and what was not run.

## The published package (24 December 2026)

Package: `TA-radware-cwaap-audit-collector-1.1.0.tar.gz`, SHA-256 `91c6ec81a02bbc26b97a0773998eaa48a5cbe18889c7df5007c9a52e9f9f8e5d`.

It is the first build (next section) with three changes: known issues 8 (`activity` empty beside 7857), 9 (wrong event times after a login from an IPv6 address) and 10 (`context` is not collected).

| Check | Result |
|---|---|
| Offline tests on the built package | 52 of 52, 157 of 157, 2 of 2. `compare_with_1_0_0.py`: 24,000 runs identical to 1.0.0 |
| AppInspect 4.4.1, precert and cloud tag | 0 failures, 0 errors, 0 future failures in both; warnings 18 and 15 |
| Upgrade from the 1.0.0 package of Splunkbase, Splunk 9.4.18 | 414 events before and after, checkpoint and key kept. After adding the Unified Account ID without typing the key again: 5,611 portal records |
| New install beside 7857 1.0.5, Splunk 10.9.0.3 | 5,612 portal records, the next run indexed nothing |
| Every record against an independent read of the API, both servers | 5,611 of 5,611: none missing, none twice, every field equal, every event time equal to `modifiedTimestamp` |
| `context`, `csmApiKey`, `oopApiKey` in the indexed events | none |

Run on the build before it, which differs only in item 10 (Splunk 10.6.2.5): collection through an HTTP proxy, the input killed twice in the middle of a run, a wrong key and a wrong account ID. Nothing was missing or indexed twice. Splunk stopped in the middle of the first run: nothing was lost, 200 records were indexed twice, which is the limit described in the README.

Still not run: Splunk Cloud, a search head cluster, a heavy forwarder, a parent (MSSP) account, a key with a restricted role.

## The first build (22 December 2026)

The rest of this document is about the first build. It was not published.

Package: `TA-radware-cwaap-audit-collector-1.1.0.tar.gz`, 5,222,512 bytes, SHA-256 `9292aa39902f1534c3f7b22f4031e8cfd8d4b5a941abc482f08ba2e348521ade`.

## Run

| Check | How | Result |
|---|---|---|
| 1.0.0 behaviour kept | `tests/test_audit_collector.py`, unchanged from 1.0.0 | 52 of 52 |
| 1.1.0 behaviour | `tests/test_portal_audit.py`: simulated API and clock | 156 of 156 |
| Activity-log path against 1.0.0 | `tests/compare_with_1_0_0.py`: the 1.0.0 module and this one on 60 random histories (late records, records with the same time, quiet periods, outages, skewed clock, API failures, several settings) | 24,000 runs, 16,077 events: the same events, requests and checkpoints in every run. 8,007 "gap" warnings of 1.0.0 after a quiet period are gone, 1,253 after a real gap remain |
| The same three scripts on the module inside the built package | `COLLECTOR_MODULE_PATH` | same results |
| Python versions | the three scripts on the built package, in clean containers | Python 3.9.25, 3.12.15 and 3.13.18: all pass |
| The tests can fail | 18 deliberate breaks of the collector, one at a time (no duplicate check, no reconcile window, no projection, no paging cursor, checkpoint failure swallowed, answer shape not checked, full state handled wrongly, and others) | each break fails at least one check |
| Long simulated operation | inside `test_portal_audit.py`: three runs of 600 collections five minutes apart, records up to 20 hours late, API down in 15% of the runs, pages of 3 to 500 | every record indexed exactly once |
| The same with the checkpoint store failing in 20% of the runs | inside `test_portal_audit.py` | no record lost; a record is indexed twice only in the run after a store failure |
| A state far too small for the traffic | inside `test_portal_audit.py`: three runs of 300 collections, a state of 60 records, bursts of 90 records | every record indexed exactly once |
| Collector against the live API | the module with real HTTP and an in-memory checkpoint store, one account, 375 records in 14 days | 14 of 14 checks: all records collected, each equal to the API record field for field, none twice; a second run indexed nothing; the same result with pages of 40 and two-day slices; activity-log mode collected its 153 records, second run nothing; wrong key, wrong ID and another account's ID give a clear error and no event |
| Activity-log path against 1.0.0 on the live API | both modules with the same clock, look-back of 1, 30 and 100 days, two runs each | the same events, requests and checkpoint |
| Same data as the portal | the portal's Audit Logs page for the same account | "Last 1 Week": 267 records in the portal, 267 from the API with a `modifiedTimestamp` filter; Application Protection only: 108 and 108; the page's Date and Time is `modifiedTimestamp` |
| Clean build | `build.py` in a clean `python:3.12-slim` container, ucc-gen 6.6.0, from this source | builds; no platform binaries; `lib/` identical to a 1.0.0 package built the same way |
| AppInspect | splunk-appinspect 4.4.1, precert and cloud tag | 0 failures, 0 errors, 0 future failures in both; warnings 16 and 14, the same checks as the 1.0.0 control build |
| Package content | file-by-file comparison with the 1.0.0 control build and with this source | only the expected files differ from 1.0.0; the collector files, `props.conf` and `README.txt` in the package are byte-identical to this source |
| Independent review | a second reviewer read the whole change and tried to break it with scripts | six findings, listed below |
| Real Splunk | Splunk Enterprise 10.6.2.5 (Python 3.13.11) and 9.3.14 (Python 3.9.20) in containers, the add-on's own REST handler and Splunk Web, the live API | see "In a real Splunk" below |

## In a real Splunk

Done on 22 December 2026 with this package, one Radware Cloud account, index `radware_audit`, interval 60 seconds.

**Upgrade (Splunk 10.6.2.5).** Installed 1.0.0, created an input with the Application Protection ID and a 30-day look-back: 153 events. Its second run logged the "gap since checkpoint" warning of known issue 3. Installed 1.1.0 over it and restarted:

- The input, its encrypted API key and its checkpoint were unchanged. The next runs indexed nothing and logged the info line in place of the warning.
- Edited the input as "Upgrade from 1.0.0" in `README.txt` says (Unified Account ID added). The next run indexed 375 portal audit events with source `radware:cwaap:audit:portal`. The following runs indexed nothing.
- The 375 events were compared with a new, independent read of the API: the same 375 record IDs and the same `modifiedTimestamp` on each.
- `_time` equals `modifiedTimestamp` on 375 of 375. The search-time fields `id`, `details`, `userIP`, `country`, `activity`, `user_agent` equal the record's fields on all events, and `user` on 374 (one record has no user). The 153 activity-log events kept their fields.
- The four example searches of `README.txt` return the expected rows: 170 logins, 1 failed login, 24 API key changes (11 created, 8 changed, 5 deleted).
- Splunk restarted twice: nothing indexed again.
- The input form in Splunk Web shows the new field. A UUID typed as Unified Account ID, and a form with no ID, are refused with a clear message. Saving the existing input through the form keeps its key working.
- 15 valid and invalid inputs through the REST handler: accepted and refused as designed.

**KV store failures (Splunk 10.6.2.5).**

- The KV store answering HTTP 503 for a few seconds after a restart: the library retried, the run continued, nothing indexed twice.
- The KV store not answering (its processes frozen): the run waited, indexed nothing, and continued when the store answered again.
- The KV store in the state "failed" (HTTP 503 on every call): the run logged "checkpoint store (KV store) unavailable" and indexed nothing. After a restart of Splunk the input continued from its saved position. Nothing was indexed twice.

**Fresh install (Splunk 9.3.14, Python 3.9).** Installed 1.1.0, created one input with only the Unified Account ID and one with only the Application Protection ID: 375 and 153 events, each input with its own position in the KV store, no errors, the same fields and search results as above.

**Two things learned.**

- Splunk does not extract the JSON key `_id` as a field (0 of 375 events, on both versions). The `id` field works because `EVAL-id` reads it from the raw event with `spath`.
- A hidden setting written into `inputs.conf` (`portal_page_size`) reaches the input. `splunk btool check` reports it as "Invalid key", because it is not in `inputs.conf.spec`.

## Findings of the independent review, and what was done

1. **The first version of the quiet-period fix (known issue 3) lost records that 1.0.0 collects.** Removed. The activity-log path now reads exactly what 1.0.0 read; only the log message changes. Proven by `compare_with_1_0_0.py`.
2. **An HTTP 200 answer without the API's shape, or with fewer records than announced, marked a period of a long look-back as read.** Now such an answer is a failed request, and a short answer is read again (three passes, merged).
3. **With more than 50,000 records in the reconcile window, the overflow was indexed again on every run.** Now the window is shortened to the newest 50,000 records, and nothing is indexed twice.
4. **A record the API returns from outside the period asked for was indexed on every run.** Now it is remembered as long as that period can be asked for again. Not seen on the live API.
5. **A `modifiedTimestamp` of infinity or NaN crashed the run.** Now such a time is ignored and the record's `timestamp` is used.
6. **`EVAL-id` relied on Splunk extracting the JSON key `_id`.** It now also reads `_id` from the raw event with `spath`. Confirmed in a real Splunk: without this the `id` field would be empty.

Each of 1 to 5 has tests, and a deliberate break of each fix is caught. What the review found and was not changed is under "Limits of 1.1.0" in `docs/known-issues.md`.

## Not run

- Splunk Cloud, a search head cluster, a heavy forwarder, and Splunk versions other than the two above.
- An upgrade from the 1.0.0 package of Splunkbase. The 1.0.0 used here was built from the 1.0.0 source.
- A Splunk stopped in the middle of a run of the input (the runs here take two seconds).
- A proxy.
- A second account, a parent (MSSP) account, a key with a restricted role.
- Splunk Cloud vetting (done by Splunkbase after upload).
- The items under "Not tested for the portal audit log" in `docs/known-issues.md`.
