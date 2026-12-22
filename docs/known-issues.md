# Known issues in 1.0.0 and next steps

Each item says how it was found. "Code reading" means it was found in the source but not yet reproduced on 9741. The same kind of bug was reproduced live on the 7857 add-on and fixed in 7857 1.0.5. Its code is at https://github.com/SeanGit95/Radware-CWAAP-Splunk-Event-Collector (diff between tags `v1.0.4` and `v1.0.5`).

## Bugs

### 1. A KV store failure restarts collection and indexes records twice

Found by code reading. Same bug reproduced live on 7857 1.0.4.

`get_check_point()` in `cwaap_audit_helper.py` returns `None` when the KV store read fails (for example HTTP 503 while the KV store starts). The collector treats that as a first run and collects the initial look-back again (default one day). Records already indexed are indexed again.

Fix: port 7857 1.0.5. The helper raises a dedicated error on a read failure, and the run collects nothing and logs an error until the KV store is back. Test it with a fake helper that fails the read, and in Docker by stopping the KV store.

### 2. The rate limit sent as HTTP 400 stops the run

Found by code reading. The 400 form of the rate limit was seen live on the reporter API.

`_post()` treats every HTTP 400 as permanent. The API sometimes sends its rate limit as HTTP 400 with `E0000047` ("exceeded rate limit"). The run stops and logs an error. The next run resumes from the checkpoint, so no record is lost, but each occurrence is logged as an error and delays collection by one interval.

Fix: as in 7857 1.0.5, retry a 400 whose body contains `E0000047` or `exceeded rate limit` like a 429.

### 3. Misleading warning after a quiet period

Found in testing (October 2026). No data loss.

When the account has no audit records for longer than the maximum catch-up (default one day), the checkpoint stays at the last record. The next run logs "gap since checkpoint ... exceeds the maximum catch-up ... records older than ... are skipped", although there were no records in the gap.

Fix: as in 7857 1.0.5, save how far each run read, not only the last record. The next run then starts at the end of the last read, minus a margin for records that reach the API late (7857 uses 15 minutes).

## Open questions to test on a live account

### 4. Page order for records with the same time

Paging sorts on `startDate` only. On the reporter API, records with the same timestamp come back in a different order on each page request (7857 lost one record at a page boundary this way). This was not tested on the audit endpoint.

It matters only when a one-day slice has more than 200 records and records with the same `startDate` sit on a page boundary. The audit log is low volume, so this is rare. Test: read a busy day several times with a small page size (for example 5) and compare the record sets. If they differ, add a second sort field and a check against `metaData.totalHits`, as in 7857 1.0.5. The audit records have no `_id` field that we have seen, so find a field the API accepts as a second sort first.

### 5. Is `trackingId` unique per record?

The duplicate check uses `trackingId`. On the reporter API, the transaction ID turned out to be shared by several events of one request, and 7857 dropped events because of it. No shared `trackingId` was seen in the audit log, but it was not proven unique. Test: count records and distinct `(startDate, trackingId)` pairs over 100 days on a busy account.

## Documentation

### 6. The add-on README and the Splunkbase listing claim too much

`package/README.txt` (shipped in 1.0.0) and the Splunkbase listing for app 9741 say the add-on collects logins and user and API key management. The API does not return console logins or API key changes (see `docs/radware-api.md`). The 7857 listing was corrected in December 2026 with this text: "Application Protection activity, such as changes to applications, CDN and API protection settings. Console logins and API key changes are not available through the API, so the add-on cannot collect them."

Fix the Splunkbase listing text now. Fix `package/README.txt` in the next release.

## Small items

- `page_size`, `request_timeout` and `backfill_chunk_minutes` are read by the code but are not in the UI.
- `USER_AGENT` repeats the version number. Change it with every release (see the release checklist in `docs/development.md`).
