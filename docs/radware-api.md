# Radware Cloud API: tested behaviour

These facts were tested against live Radware Cloud WAAP accounts between September and December 2026. Each item says which endpoint it was tested on. The Radware Cloud Services API User Guide (v5.5, July 2026) documents both audit endpoints: "User Activity Logs" and "Retrieve Audit Logs". Where this page and the guide differ, this page reflects what the API returned.

The API has two audit endpoints. The activity-log endpoint returns Application Protection changes only. The portal audit endpoint (`auditmessages`, further down) returns the whole portal audit log, logins and API key changes included.

## Activity-log endpoint (Application Protection)

`POST https://api.radwarecloud.app/v1/userActivityLogs/reports/`

The path ends with a slash. The reporter paths used by the 7857 add-on (`/mgmt/monitor/reporter/reports-ext/APPWALL_REPORTS` and `L7_DDOS_ATTACK_REPORT`) do not.

### Headers

| Header | Value |
|---|---|
| `X-API-KEY` | The API key (portal: Accounts > API Keys). |
| `Context` | The **Application Protection ID**, a UUID (portal: Accounts > API Keys > Account ID Details). |
| `Content-Type` | `application/json` |

The account ID inside the key (a 24-character hex value) is **not** the context. With it, or with no context, the API answers HTTP 401 with an empty body.

### Request body

```json
{
  "criteria": [{"type": "timeFilter", "field": "startDate", "includeLower": true, "includeUpper": true,
                "lower": 1767225600000, "upper": 1767311999999}],
  "pagination": {"page": 0, "size": 200},
  "order": [{"type": "Order", "order": "ASC", "field": "startDate"}]
}
```

- Times are epoch milliseconds. Both bounds are inclusive.
- `page` starts at 0. No page-size limit was seen.
- `order ASC` on `startDate` is honoured.
- History is limited to 100 days. A `lower` older than that returns HTTP 400.

### Response

- The records are in `userActivityLogs`, and the total is in `metaData.totalHits`. The collector also accepts records wrapped as `{"row": {...}}`.
- Record fields seen: `startDate`, `trackingId`, `userEmail`, `processTypeText`, `status`, `referenceId`, `activityType` (an object with `Value`), `userIp`, `userAgent`, `userCountry`, `hidden`, `metadata`.

### What the activity log contains

Compared with the portal's Audit Logs page on two accounts (October and December 2026):

- **Returned:** Application Protection entries, for example changes to applications, CDN and API protection settings. On one account the API returned the full Application Protection audit log of the account (all applications and users, 320 records in 100 days), and the add-on indexed the same 320.
- **Not returned by this endpoint:** System entries (console logins, notifications), Infrastructure Protection entries (for example API key create and update) and standalone Bot Manager entries. On one account the portal showed 7 entries for a week and the API returned the 2 Application Protection ones. These entries are returned by the portal audit endpoint below.
- Tested in December 2026 on one account (153 records in 13 days): every `trackingId` was different, no two records had the same `startDate`, and reading the busiest day (31 records) twice in pages of 25 returned the same 31 records. Records with the same `startDate` on a page boundary could not be tested, because the account had none.
- A key reads only its own account. A parent or sibling account's ID as context returns HTTP 401.

## Portal audit endpoint (`auditmessages`)

`POST https://api.radwarecloud.app/api/sdcc/system/core/analytics/object/auditmessages`

"Retrieve Audit Logs" in the API guide. Everything in this section was tested in December 2026 on one account with 373 to 375 audit records in 13 days, with an ordinary API key.

### Headers

| Header | Value |
|---|---|
| `X-API-KEY` | The API key. |
| `Context` | The **Unified Account ID**, 24 hexadecimal characters (portal: Accounts > API Keys > Account ID Details). |
| `Content-Type` | `application/json` |

The Application Protection ID as context returns HTTP 401 with an empty body. So does the Unified Account ID of another account. A wrong key returns HTTP 403 `{"message":"Invalid token","type":"AuthenticationServiceException"}`.

### Request body

```json
{
  "criteria": [{"key": "modifiedTimestamp", "value": [1797800000000, 1797900000000]}],
  "projection": ["action", "userName", "description", "serviceType", "timestamp", "modifiedTimestamp"],
  "sort": "modifiedTimestamp:ASC",
  "pageInstruction": {"size": 500}
}
```

- **`projection` is needed.** Without it each record is only `{"_id": ...}`. The fields of the guide are returned, except `filePath` (never present) and `id` (the record ID is `_id`). `modifiedTimestamp` and `type` (always `AUDIT`) are returned too when asked for. Other names tried were ignored.
- **Time filter: `modifiedTimestamp` only.** A `[from, to]` pair of epoch milliseconds. `from` is inclusive and `to` is exclusive. A `timestamp` or `createdTimestamp` range returns no records. `from` = 0 returned HTTP 500; a `from` 1000 days back worked.
- `serviceType` and `action` criteria work as exact matches, and combine with the time filter.
- `sort` is `"<field>:ASC"` or `"<field>:DESC"`. `timestamp` and `modifiedTimestamp` are honoured.
- Paging: `pageInstruction` with `size`. For the next page add `"id": <_id of the last record>` and `"direction": "NEXT"`. Stop when `pageDescriptor.hasNext` is false. Paging stayed complete when many records had the same sort value (sorted on `serviceType` and on `action`, pages of 40 and 25: 373 of 373, none twice). `take` and `skip` work only together with `size` (HTTP 400 without it). A page size of 10,000 was accepted.

### Response

- Records are in `documents`. `pageDescriptor` holds `total`, `pageSize`, `hasNext`, `hasPrev`.
- A period without records returns `{"documents": [], "pageDescriptor": {"total": 0, "pageSize": 0, "hasNext": false, "hasPrev": false}}`. `total` was the same on the first and the last page, and equal to the number of records returned (375 of 375).
- Record fields: `_id` (24 hexadecimal characters), `modifiedTimestamp` (ISO 8601 text, UTC, milliseconds), `timestamp` (epoch milliseconds), `serviceType`, `action`, `entityTypeAlias`, `entityTypeDescription`, `entityName`, `entityId`, `description`, `userName`, `address`, `countryCode`, `countryName`, `userAgent`, `status`, `accountName`, `accountId`, `context`, `type`.

### The two time fields

- For system, API key and service records `timestamp` and `modifiedTimestamp` are the same instant.
- For Application Protection change records `timestamp` is later than `modifiedTimestamp`, by minutes up to 40 hours.
- The portal's Audit Logs page shows and filters on `modifiedTimestamp`. Checked on one record whose two times were 13 hours apart, and by count: the page's "Last 1 Week" showed 267 records and 108 for Application Protection, the same as a `modifiedTimestamp` filter (a `timestamp` comparison gives 268 and 109).
- The collector therefore filters on `modifiedTimestamp` and uses it as the event time.

### Late records and changes

The first four bytes of `_id` are the time the record was created. Compared with `modifiedTimestamp` on 373 records:

- 228 records: within 5 seconds. These are the system, API key and service records.
- 134 records, all Application Protection changes: created 5 seconds to 9 minutes before their `modifiedTimestamp`, and one record a day before. So these records are written when the operation starts and stamped again later. Whether the API shows such a record before its last stamp was not observed (no operation was running during the tests).
- One record: created three hours after its `modifiedTimestamp`. So a record can appear in the API some time after the time it carries.
- No record changed between reads 24 hours apart (373 records compared field by field). All of them were older than a day by then.

The collector is built for both cases. It reads the last day again on every run, so a record that appears late is found. It remembers each record by `_id` and `modifiedTimestamp`, so a record that the portal stamps again is indexed again with its new content, as a second event with the same `_id`.

### What the portal audit log contains

On the test account: logins (170, one of them failed), logouts (13), sign-up and invitation (1 each), API key create, update and delete (24, `serviceType` `CDDOS`, `entityTypeAlias` `AccountKey`), service and account creation (11), and Application Protection changes (155, `serviceType` `CWAF`).

Every record of the activity-log endpoint was also here: 153 of 153, with the same text (`processTypeText` = `description`). The IDs differ (`trackingId` is not `_id`). The twin's `modifiedTimestamp` was 14 ms to 9 minutes after the activity log's `startDate`, and a day after for one record.

In the portal, the Audit Logs page of a parent (MSSP) account also lists the records of its child accounts. What the API returns for a parent account's key was not tested.

### Rate limits

About 60 calls at two per second got no refusal on the test account. Limits were not measured further.

## Errors

| What you send | What you get | Tested on |
|---|---|---|
| Wrong or missing `Context` | 401, empty body | reporter |
| Invalid key | 403 `Api Key is invalid` | reporter |
| No key | 403 `Authentication Failed` | reporter |
| Disabled key | `Api Key is disabled` | audit |
| GET instead of POST, a wrong path, or the key as `Authorization: Bearer` | 403 `Full authentication is required ... InsufficientAuthenticationException`. The request never reaches the API-key check. | reporter |
| `lower` older than 100 days | 400 | audit |

The portal's "Number of Times Used" for a key also counts requests that fail on the context.

## Rate limits

Tested on the reporter endpoints:

- On one account the API allowed about 20 calls and then refused calls for about 60 seconds.
- The refusal comes either as HTTP 429 or as **HTTP 400 with `E0000047`** ("exceeded rate limit"). E0000047 is the identity provider's "too many requests" error, wrapped by the API as a 400. Treat it like a 429.
- On another account, 70 calls at about 10 per minute got no refusal. Limits differ by account.

The audit endpoint is behind the same gateway, but its limits were not measured separately.

## Reporter endpoint behaviour (7857), for comparison

Found while fixing the 7857 add-on. None of this was tested on the audit endpoint:

- The reporter time filter applies to an internal batch time (about 15 seconds), not to the record timestamp. Paging by record timestamp re-reads the batch.
- Without a second sort field, records with the same timestamp come back in a different order on each page request, so a record at a page boundary can be skipped or read twice. 7857 1.0.5 sorts on `_id` as the second field (sorting on `id` breaks the query).
- `page * size + size > 10,000` returns HTTP 400 `Required request body is missing`. The API serves at most 10,000 results per query.
- The transaction ID is shared by several events of one request. Only `_id` is unique per event.
