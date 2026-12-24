# Known issues and open questions (after 1.1.0)

Each item says how it was found and how it was tested. The sibling add-on 7857 had the same kind of bugs; they were reproduced live there and fixed in 7857 1.0.5. Its code is at https://github.com/rdwr-seanr/Radware-CWAAP-Splunk-Event-Collector (diff between tags `v1.0.4` and `v1.0.5`).

## Fixed in 1.1.0

### 1. A KV store failure restarted collection and indexed records twice

`get_check_point()` in `cwaap_audit_helper.py` returned `None` when the KV store read failed (for example HTTP 503 while the KV store starts). The collector took that for a first run and collected the initial look-back again.

Now the helper raises `CheckpointUnavailable` on a failed read or write. A run first writes a test record to the KV store, and stops before any request and any event when the store does not work. Stored state that cannot be parsed stops a portal run too, instead of starting over. Tested offline with a helper that fails reads, writes, and writes in the middle of a run (`tests/test_portal_audit.py`, sections P10 and A).

### 2. The rate limit sent as HTTP 400 stopped the run

`_post()` now treats HTTP 400 with `E0000047` or "exceeded rate limit" in the body like HTTP 429: it waits for `Retry-After` (default 60 seconds) and tries again. Tested offline on both endpoints. The 400 form was not seen live on either audit endpoint.

### 3. Misleading "gap since checkpoint" warning after a quiet period

Activity-log inputs now save when the last complete run was (KV key `<input>:audit:read_ts`). When the checkpoint is older than the maximum catch-up and that run is recent, the account was quiet: an info line is logged in place of the warning. The period that is read is exactly the one 1.0.0 read. The checkpoint key and format are unchanged. Tested offline (section A), and by `tests/compare_with_1_0_0.py`: same events and same requests as 1.0.0 in 24,000 simulated runs. Portal inputs never had this problem: their state holds the read position.

A first version of this fix started the next run 15 minutes before the end of the last complete run. A review showed that it loses records in three cases that 1.0.0 handles: a record the API shows more than 15 minutes late on a quiet account, a collector clock ahead of the API's, and an API that answers "no records" for a while. It was removed. Do not bring it back.

### 6. The add-on README claimed too much

`package/README.txt` now says which log each ID collects. With a Unified Account ID the add-on does collect logins and API key changes. The Splunkbase listing text for app 9741 still has to be updated by the app owner.

### 8. `activity` was empty when 7857 is installed on the same Splunk

7857 defines `EVAL-activity` for the same sourcetype `radware:cwaap:audit`, and Splunk used its definition, which does not know the portal records. `props.conf` now also sets `EVAL-activity` in a `[source::radware:cwaap:audit:portal]` stanza, which has precedence over a sourcetype stanza. Reproduced and fixed on Splunk 10.6.2.5 with 7857 1.0.5 beside this add-on: `activity` empty on portal events before, filled after, with and without 7857.

### 9. Wrong event time after a login from an IPv6 address (portal audit log)

The first build of 1.1.0 gave Splunk the right time for every event, but `props.conf` did not stop Splunk from searching the event text for a time. Splunk read a time in an IPv6 address (`2a01:e0a:bc4:55a0:...` as 4:55), and every following event without such text got the time of the previous event. On a live account 5,543 of 5,603 events had a wrong `_time`, the same on Splunk 9.4.18 and 10.6.2.5. An account without IPv6 logins does not show it. `DATETIME_CONFIG = NONE` in the `[source::radware:cwaap:audit:portal]` stanza fixes it. The Application Protection activity log is not affected: 1,050 of 1,050 events had the right time.

### 10. The `context` field is not collected

The first build of 1.1.0 asked for `context`. It holds the whole configuration before and after a change: 98.5% of the data on a live account, up to 3 MB in one record, and it can hold sensitive settings. The published 1.1.0 does not ask the API for it. Do not add it back without a filter.

## Limits of 1.1.0

- **History:** on a live account the API returned about the last three months of the portal audit log, whatever look-back was asked for. One record disappeared from the API when it was 92 days old.
- **Many requests in a short time:** after about 90 requests in 18 seconds the API answered HTTP 403 with an HTML page and a transaction ID. The collector logs it as an authorization failure, which is misleading, and the next run continues from the same slice. Seen with a two-year look-back (105 one-week slices). Nothing was lost or indexed twice.

- **Records that appear more than one day late are not collected** (portal audit log). Each run reads the last day again. The latest record seen in tests was three hours late. The hidden setting `reconcile_window_minutes` widens the window.
- **A record can be indexed twice** when the portal stamps it again after writing it, or when the input is stopped in the middle of a run (at most 200 records). Both events have the same `_id` (search field `id`).
- **Switching an existing input to the portal audit log indexes the Application Protection changes of the look-back period a second time**, in the portal format. The collector cannot know which of them 1.0.0 indexed, and it does not skip any, so that none is lost. The two formats differ in the `source` field.
- **Activity-log inputs: a first run that stops part of the way through a long look-back** is continued with the maximum catch-up limit (default one day), so the rest of the look-back can be cut. This is the 1.0.0 behaviour. Portal inputs do not have this limit: the catch-up limit applies only after the look-back was read to the end once.
- **More than 50,000 records in the reconcile window** (portal audit log): the input remembers the newest 50,000 and reads again only their period. A record with an earlier time that the API shows later is not collected. A warning is logged. Nothing is indexed twice.
- **The API returns fewer records than the `total` it announces**, three times in a row: what it returned is indexed and a warning is logged. The next runs read the reconcile window again. A record of that period before the window that was not returned is not collected. Not seen on the live API.
- **A KV store that does not answer at all** (no error, no answer): the run waits until it answers. Seen in the lab with the store's processes frozen. Nothing is lost or indexed twice.
- **The state write fails while the small test write at the start of the run works**: each run indexes up to 200 records, stops, and indexes them again on the next run. It would need a KV store that refuses a document of a few megabytes. Not seen.
- **Bounded repeats after a change of settings or clock** (portal audit log): raising `reconcile_window_minutes` indexes the records of the added period a second time, once. So does a system clock that is set back.
- **A very busy account** (portal audit log): the state is written in full at the end of every run and after every 200 events, 3 MB at 50,000 records. One slice is held in memory. A slice with more than a million records stops the run on every attempt until `portal_chunk_minutes` is lowered.

## Open questions to test on a live account

### 4. Page order for records with the same time (activity log)

Paging sorts on `startDate` only. On the reporter API, records with the same timestamp come back in a different order on each page request. On the activity-log endpoint this is still not tested: the test account had no two records with the same `startDate`. Reading its busiest day (31 records) twice in pages of 25 gave the same 31 records. It matters only when a one-day slice has more than 200 records and records with the same `startDate` sit on a page boundary.

The portal audit endpoint was tested for this and pages completely (see `docs/radware-api.md`).

### 5. Is `trackingId` unique per record? (activity log)

On the test account 153 records had 153 different `trackingId` values. Not proven on a busy account.

### 7. Not tested for the portal audit log

- An account other than the one test account, a parent (MSSP) account, and a key with a restricted role.
- Whether the API shows an Application Protection record before the operation completes (see "Late records and changes" in `docs/radware-api.md`).
- Rate limits of the endpoint.
- More than 500 records in one slice against the live API with the default page size. Paging was tested live with pages of 7 to 100 and offline with 1,205 records.

## Small items

- Hidden settings, read by the code but not in the UI and not in `inputs.conf.spec`. Splunk passes them to the input (tested with `portal_page_size` on Splunk 10.6), and `splunk btool check` reports them as "Invalid key": `page_size`, `request_timeout`, `backfill_chunk_minutes` (activity log); `portal_page_size` (500), `portal_chunk_minutes` (10080), `reconcile_window_minutes` (1440), `request_timeout` (portal audit log).
- `USER_AGENT` repeats the version number. Change it with every release (see the release checklist in `docs/development.md`).
- The log line for the last failed attempt of a request reads "retry 4/3".
