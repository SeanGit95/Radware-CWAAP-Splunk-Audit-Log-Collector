# Radware Cloud API: tested behaviour

These facts were tested against live Radware Cloud WAAP accounts between September and December 2026. Each item says which endpoint it was tested on. The Radware Cloud Services API User Guide (v5.5, July 2026) documents the audit endpoint. Where this page and the guide differ, this page reflects what the API returned.

## Audit endpoint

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

### What the audit log contains

Compared with the portal's Audit Logs page on two accounts (October and December 2026):

- **Returned:** Application Protection entries, for example changes to applications, CDN and API protection settings. On one account the API returned the full Application Protection audit log of the account (all applications and users, 320 records in 100 days), and the add-on indexed the same 320.
- **Not returned:** System entries (console logins, notifications), Infrastructure Protection entries (for example API key create and update) and standalone Bot Manager entries. On one account the portal showed 7 entries for a week and the API returned the 2 Application Protection ones.
- A key reads only its own account. A parent or sibling account's ID as context returns HTTP 401.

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
