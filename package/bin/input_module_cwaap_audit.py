# encoding: utf-8
#
# Radware CWAAP Audit Log Collector - modular-input logic
#
# Author : Sean Ramati
# Created: 2026-09-08 (1.0.0)
#
# Collects the Radware Cloud portal audit log through the Radware Cloud API
# and writes one JSON event per record. Two sources, chosen per input:
#   * portal audit log (1.1.0) - every service of the account: console logins
#     and logouts, API keys, Application Protection, ... Used when the input
#     has a Unified Account ID.
#   * Application Protection activity log (1.0.0) - used when the input has
#     only an Application Protection ID. Same requests, events and checkpoint
#     as 1.0.0.
# The module has no Splunk-runtime dependency so the offline test-suite can
# exercise it; cwaap_audit_helper.py adapts it to the UCC / solnlib runtime
# through the small "helper" interface used below (get_arg, checkpoints,
# send_http_request, new_event, logging).
# ---------------------------------------------------------------------------

from __future__ import annotations

import calendar
import hashlib
import json
import math
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

# ----------------------- Configuration constants --------------------------
API_HOST       = "https://api.radwarecloud.app"
AUDIT_ENDPOINT = f"{API_HOST}/v1/userActivityLogs/reports/"
SOURCE         = "radware:cwaap:audit"
SOURCETYPE     = "radware:cwaap:audit"
TIME_FIELD     = "startDate"            # epoch milliseconds
ROWS_KEY       = "userActivityLogs"
ID_FIELDS      = ("trackingId", "id")
USER_AGENT     = "TA-radware-cwaap-audit-collector/1.1.0"

DEFAULT_PAGE_SIZE            = 200
DEFAULT_TIMEOUT_SEC          = 30
DEFAULT_CHUNK_MIN            = 1440     # one-day slices: the audit log is low volume
DEFAULT_MAX_BACKFILL_MIN     = 1440     # steady-state catch-up cap after an outage
DEFAULT_INITIAL_LOOKBACK_MIN = 1440     # history collected on the very first run
API_MAX_DAYS                 = 100      # the API rejects start dates older than this
API_MAX_MINUTES              = API_MAX_DAYS * 1440
CHECKPOINT_FMT               = "{stanza}:audit:last_ts"
MAX_RETRIES                  = 3
BACKOFF_BASE_SEC             = 2
MAX_IDS_PER_CHECKPOINT       = 5000

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# ---- portal audit log (1.1.0) ----
PORTAL_ENDPOINT   = f"{API_HOST}/api/sdcc/system/core/analytics/object/auditmessages"
PORTAL_SOURCE     = "radware:cwaap:audit:portal"
PORTAL_TIME_FIELD = "modifiedTimestamp"   # ISO-8601 in the record; the range filter takes epoch ms
# Without a projection the API returns only the record id. "context" is left out on purpose: it
# is the whole configuration before and after a change (up to 3 MB in one record) and can hold
# sensitive settings, which do not belong in a log index. These are the other fields
# of the API guide plus modifiedTimestamp and type.
PORTAL_PROJECTION = ["id", "accountName", "accountId", "address", "countryName", "countryCode",
                     "action", "userName", "timestamp", "modifiedTimestamp", "entityTypeAlias",
                     "entityTypeDescription", "entityName", "serviceType", "entityId", "description",
                     "userAgent", "status", "filePath", "type"]
PORTAL_STATE_FMT             = "{stanza}:portal:state"
READ_TS_FMT                  = "{stanza}:audit:read_ts"
PORTAL_MAX_LOOKBACK_MIN      = 1_051_200   # two years
KV_PROBE_FMT                 = "{stanza}:kv_probe"
DEFAULT_PORTAL_PAGE_SIZE     = 500
DEFAULT_PORTAL_CHUNK_MIN     = 10080    # one-week slices
DEFAULT_RECONCILE_MIN        = 1440     # every run reads the last day again (see _collect_portal)
PORTAL_FUTURE_MS             = 86_400_000   # upper bound of the last slice: now + 1 day
MAX_PORTAL_KEYS              = 50_000
MAX_PAGES_PER_SLICE          = 2000
PORTAL_READS             = 3                # passes over a period when the API returns fewer records than it announces
PORTAL_REREAD_WAIT_SEC   = 2
MAX_SANE_MS              = 32_503_680_000_000   # 1 January 3000
SAVE_EVERY_EVENTS            = 200
RATE_LIMIT_MARKERS           = ("e0000047", "exceeded rate limit")

HEX24_RE = re.compile(r"^[0-9a-fA-F]{24}$")
_ISO_RE  = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?$")


class RequestFailed(Exception):
    """Raised when a slice cannot be fetched; the run stops so no slice is skipped."""


class CheckpointUnavailable(Exception):
    """Raised by the helper when the checkpoint store (KV store) cannot be read or written.

    A failed read must never be taken for "no checkpoint": that would start a first
    run again and index records twice."""


class _Log:
    """Prefixes every message with the input name; several inputs share one log file."""

    def __init__(self, helper, stanza: str):
        self._h, self._p = helper, f"[{stanza}] "

    def debug(self, m):
        if str(self._h.get_log_level()).lower() == "debug":
            self._h.log_debug(self._p + m)

    def info(self, m):    self._h.log_info(self._p + m)
    def warning(self, m): self._h.log_warning(self._p + m)
    def error(self, m):   self._h.log_error(self._p + m)


# -------------------------- Validation callback ---------------------------
def _int_or_none(raw, label: str) -> Optional[int]:
    if raw in (None, ""):
        return None
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a whole number of minutes")


def validate_input(helper, definition):
    p = definition.parameters
    acct = str(p.get("account_id") or "").strip()
    unified = str(p.get("unified_account_id") or "").strip()
    if not acct and not unified:
        raise ValueError("Unified Account ID (for the portal audit log) or Application Protection ID "
                         "(for the Application Protection activity log) must be provided")
    if unified and UUID_RE.match(unified):
        raise ValueError("Unified Account ID must be the 24-character Unified Account ID from "
                         "Account ID Details. The value entered is a UUID, which is the "
                         "Application Protection ID")
    if not str(p.get("api_key") or "").strip():
        raise ValueError("API Key must be provided")
    lb = _int_or_none(p.get("initial_lookback_minutes"), "Initial look-back")
    if lb is not None and lb < 0:
        raise ValueError("Initial look-back must be zero or positive")
    if lb is not None and lb > API_MAX_MINUTES and not unified:
        raise ValueError(f"Initial look-back must be between 0 and {API_MAX_MINUTES} minutes "
                         f"({API_MAX_DAYS} days, the history the audit API serves)")
    if lb is not None and lb > PORTAL_MAX_LOOKBACK_MIN:
        raise ValueError(f"Initial look-back must be between 0 and {PORTAL_MAX_LOOKBACK_MIN} minutes (two years)")
    cap = _int_or_none(p.get("max_backfill_minutes"), "Maximum catch-up")
    if cap is not None and cap < 0:
        raise ValueError("Maximum catch-up must be zero or positive")


# ----------------------------- Misc. helpers ------------------------------
def _utc(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _int_arg(helper, lg: _Log, name: str, default: int) -> int:
    raw = helper.get_arg(name)
    if raw in (None, ""):
        return default
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        lg.warning(f"{name}={raw!r} is not a whole number; using {default}")
        return default


def _safe_interval_sec(helper) -> int:
    try:
        return max(int(helper.get_interval()), 60)
    except Exception:
        return 300


# ------------------------------ Stanza name -------------------------------
def _stanza_name(helper) -> str:
    """Input name without the 'cwaap_audit://' scheme prefix.

    Accepts a plain string or a list (both shapes exist across helper
    implementations)."""
    names = helper.get_input_stanza_names()
    if isinstance(names, (list, tuple, set)):
        names = next(iter(names), "") if names else ""
    name = str(names or "default")
    return name.split("://", 1)[1] if "://" in name else name


# ------------------------------ Checkpoints -------------------------------
# Stored value is JSON: {"ts": <newest event ms>, "ids": [<ids seen at ts>]}.
# A bare integer (older format) is accepted as {"ts": n, "ids": []}.
def _cp_read(helper, key: str):
    """Read one checkpoint. Any failure becomes CheckpointUnavailable."""
    try:
        return helper.get_check_point(key)
    except CheckpointUnavailable:
        raise
    except Exception as exc:
        raise CheckpointUnavailable(f"read of '{key}' failed: {exc}")


def _cp_write(helper, key: str, value: str):
    """Write one checkpoint, three attempts. Any failure becomes CheckpointUnavailable."""
    last: Optional[Exception] = None
    for n in range(3):
        try:
            helper.save_check_point(key, value)
            return
        except Exception as exc:
            last = exc
            if n < 2:
                time.sleep(BACKOFF_BASE_SEC * math.pow(2, n))
    raise CheckpointUnavailable(f"write of '{key}' failed: {last}")


def _load_read_ts(helper, stanza) -> Optional[int]:
    """End of the last complete activity-log run (1.1.0), or None."""
    raw = _cp_read(helper, READ_TS_FMT.format(stanza=stanza))
    if raw in (None, ""):
        return None
    try:
        obj = raw if isinstance(raw, dict) else json.loads(str(raw))
        return int(obj["ts"]) if isinstance(obj, dict) else int(obj)
    except Exception:
        return None


def _load_checkpoint(helper, lg: _Log, stanza) -> Tuple[Optional[int], Set[str]]:
    raw = _cp_read(helper, CHECKPOINT_FMT.format(stanza=stanza))
    if raw in (None, ""):
        return None, set()
    try:
        if isinstance(raw, dict):
            obj = raw
        else:
            txt = str(raw).strip()
            obj = json.loads(txt) if txt.startswith("{") else {"ts": int(float(txt)), "ids": []}
        ts = int(obj.get("ts"))
        ids = set(str(i) for i in obj.get("ids", []))
        return ts, ids
    except Exception as exc:
        lg.warning(f"unreadable checkpoint {raw!r} ({exc}); ignoring it")
        return None, set()


def _save_checkpoint(helper, stanza, ts_ms: int, ids: Set[str]):
    payload = {"ts": int(ts_ms), "ids": sorted(ids)[:MAX_IDS_PER_CHECKPOINT]}
    _cp_write(helper, CHECKPOINT_FMT.format(stanza=stanza), json.dumps(payload))


# ---------------------------- Request helpers -----------------------------
def _make_payload(lower: int, upper: int, page: int, size: int) -> Dict[str, Any]:
    return {
        "criteria": [{
            "type": "timeFilter",
            "field": TIME_FIELD,
            "includeLower": True,
            "includeUpper": True,
            "lower": lower,
            "upper": upper,
        }],
        "pagination": {"page": page, "size": size},
        "order": [{"type": "Order", "order": "ASC", "field": TIME_FIELD}],
    }


AUTH_HINT_ACTIVITY = ("check that the API key is enabled and that the Application "
                      "Protection ID (context header) is the UUID from Account ID Details")
AUTH_HINT_PORTAL   = ("check that the API key is enabled and that the Unified Account ID "
                      "(context header) is the 24-character value from Account ID Details")


def _retry_after(r) -> int:
    try:
        return max(1, min(int(float((getattr(r, "headers", None) or {}).get("Retry-After", "60") or 60)), 900))
    except (TypeError, ValueError):
        return 60


def _post(helper, lg: _Log, hdrs, body, tout, url: str = AUDIT_ENDPOINT,
          auth_hint: str = AUTH_HINT_ACTIVITY) -> Dict[str, Any]:
    """POST one page. Returns the parsed body; raises RequestFailed when the
    page cannot be fetched (auth error, bad request, or retries exhausted)."""
    for n in range(MAX_RETRIES + 1):
        try:
            r = helper.send_http_request(url, "POST", payload=json.dumps(body),
                                         headers=hdrs, timeout=tout, verify=True, use_proxy=True)
            sc = r.status_code
            lg.debug(f"HTTP {sc} {url}")
            if sc == 200:
                data = r.json()
                return data if isinstance(data, dict) else {}
            if sc in (401, 403):
                raise RequestFailed(f"authentication/authorization failure ({sc}): {r.text[:300]} - {auth_hint}")
            text = str(getattr(r, "text", "") or "")
            # The API sometimes sends its rate limit as HTTP 400 with E0000047. Treat it as a 429.
            if sc == 429 or (sc == 400 and any(m in text.lower() for m in RATE_LIMIT_MARKERS)):
                wait = _retry_after(r)
                lg.warning(f"{sc} rate-limit - waiting {wait}s")
                time.sleep(wait)
                continue
            if sc == 400:
                raise RequestFailed(f"bad request (400): {text[:300]}")
            if sc == 404:
                raise RequestFailed(f"endpoint not found (404): {url}")
            if sc >= 500:
                lg.warning(f"{sc} server error, retry {n + 1}/{MAX_RETRIES}")
            else:
                raise RequestFailed(f"HTTP {sc}: {r.text[:300]}")
        except RequestFailed:
            raise
        except Exception as exc:
            lg.warning(f"request error {exc}, retry {n + 1}/{MAX_RETRIES}")
        if n < MAX_RETRIES:
            time.sleep(BACKOFF_BASE_SEC * math.pow(2, n))
    raise RequestFailed(f"max retries ({MAX_RETRIES}) exceeded")


def _extract_rows(body: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = body.get(ROWS_KEY)
    if rows is None:
        rows = body.get("data") or []
    out = []
    for w in rows:
        if isinstance(w, dict) and isinstance(w.get("row"), dict):
            out.append(w["row"])
        elif isinstance(w, dict):
            out.append(w)
    return out


def _event_id(row: Dict[str, Any]) -> str:
    for f in ID_FIELDS:
        v = row.get(f)
        if v not in (None, ""):
            return str(v)
    return hashlib.sha1(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest()


def _event_ms(row: Dict[str, Any], default_ms: int) -> int:
    try:
        return int(float(row.get(TIME_FIELD)))
    except (TypeError, ValueError):
        return default_ms


# -------------------------------- Main loop -------------------------------
def collect_events(helper, ew):
    """One run of one input.

    With a Unified Account ID the input reads the portal audit log (all services).
    Without one it reads the Application Protection activity log, as 1.0.0 did."""
    helper.set_log_level(helper.get_log_level())          # honour DEBUG
    stanza = _stanza_name(helper)
    lg = _Log(helper, stanza)
    unified_id = str(helper.get_arg("unified_account_id") or "").strip()
    try:
        # Prove that the checkpoint store accepts a write before any event is written.
        # Events written without a saved checkpoint would be indexed again on the next run.
        _cp_write(helper, KV_PROBE_FMT.format(stanza=stanza), json.dumps({"ts": int(time.time() * 1000)}))
        if unified_id:
            _collect_portal(helper, ew, lg, stanza, unified_id)
        else:
            _collect_activity(helper, ew, lg, stanza)
    except CheckpointUnavailable as exc:
        lg.error(f"checkpoint store (KV store) unavailable: {exc}; the run stops here so that no "
                 f"record is indexed twice, and the next run continues from the last saved checkpoint")


def _collect_activity(helper, ew, lg: _Log, stanza: str):
    """Application Protection activity log (POST /v1/userActivityLogs/reports/), as in 1.0.0."""
    page_size    = _int_arg(helper, lg, "page_size", DEFAULT_PAGE_SIZE)
    timeout_sec  = _int_arg(helper, lg, "request_timeout", DEFAULT_TIMEOUT_SEC)
    chunk_min    = _int_arg(helper, lg, "backfill_chunk_minutes", DEFAULT_CHUNK_MIN)
    max_back_min = _int_arg(helper, lg, "max_backfill_minutes", DEFAULT_MAX_BACKFILL_MIN)
    init_lb_min  = _int_arg(helper, lg, "initial_lookback_minutes", DEFAULT_INITIAL_LOOKBACK_MIN)

    account_id = str(helper.get_arg("account_id") or "").strip()
    api_key    = helper.get_arg("api_key")
    if not account_id or not api_key:
        lg.error("Application Protection ID or API key missing; nothing to do")
        return
    if not UUID_RE.match(account_id):
        lg.warning(f"Application Protection ID '{account_id[:8]}...' is not a UUID; "
                   f"the API expects the ID shown under Accounts > API Keys > Account ID Details "
                   f"(a wrong value produces HTTP 401)")
    hdrs = {
        "X-API-KEY":    api_key,
        "Context":      account_id,
        "Content-Type": "application/json",
        "Accept":       "application/json",
        "User-Agent":   USER_AGENT,
    }

    now_ms = int(time.time() * 1000)
    cp_ts, cp_ids = _load_checkpoint(helper, lg, stanza)
    read_ts = _load_read_ts(helper, stanza)

    if cp_ts is not None:
        start_ms = cp_ts                       # resume, inclusive
        cap_min = max_back_min
    elif init_lb_min > 0:
        start_ms = now_ms - init_lb_min * 60_000
        cap_min = max(max_back_min, init_lb_min)   # the first run always covers the look-back
        lg.info(f"first run - initial look-back {init_lb_min} min")
    else:
        start_ms = now_ms - _safe_interval_sec(helper) * 1000
        cap_min = max_back_min
        lg.info(f"first run - starting from now (back-fill {_safe_interval_sec(helper)} s)")

    cap_ms = now_ms - cap_min * 60_000
    if start_ms < cap_ms:
        # The checkpoint is the time of the newest record, not the time of the last run. The
        # period read is the same as in 1.0.0 in both cases; only the message differs. When the
        # last complete run is recent, the checkpoint is old because the account was quiet.
        if cp_ts is not None and read_ts is not None and read_ts >= cap_ms:
            lg.info(f"no audit record newer than {_utc(start_ms)}; the last complete run was at "
                    f"{_utc(min(read_ts, now_ms))} - reading the last {cap_min} min")
        else:
            lg.warning(f"gap since checkpoint {_utc(start_ms)} exceeds the maximum catch-up "
                       f"of {cap_min} min - records older than {_utc(cap_ms)} are skipped")
        start_ms = cap_ms
        cp_ids = set()

    api_floor_ms = now_ms - (API_MAX_MINUTES - 60) * 60_000     # one hour of margin
    if start_ms < api_floor_ms:
        lg.warning(f"the audit API only serves the last {API_MAX_DAYS} days - "
                   f"clamping start to {_utc(api_floor_ms)}")
        start_ms = api_floor_ms
        cp_ids = set()

    lg.info(f"collecting {_utc(start_ms)} -> {_utc(now_ms)} in {chunk_min}-min slices")

    total, slices = 0, 0
    newest_ts, newest_ids = (cp_ts if cp_ts is not None else start_ms), set(cp_ids)
    floor_ts, floor_ids   = newest_ts, set(cp_ids)     # already indexed before this run
    failed: Optional[str] = None
    slice_lo = slice_hi = start_ms

    while start_ms < now_ms and failed is None:
        slice_lo, slice_hi = start_ms, min(start_ms + chunk_min * 60_000 - 1, now_ms)
        slices += 1
        page = 0
        while True:
            try:
                body = _post(helper, lg, hdrs, _make_payload(slice_lo, slice_hi, page, page_size), timeout_sec)
            except RequestFailed as exc:
                failed = str(exc)
                break
            rows = _extract_rows(body)
            if not rows:
                break
            for row in rows:
                evt_ms = _event_ms(row, slice_hi)
                evt_id = _event_id(row)
                if evt_ms < floor_ts or (evt_ms == floor_ts and evt_id in floor_ids):
                    continue                       # indexed on a previous run
                if evt_ms == newest_ts and evt_id in newest_ids:
                    continue                       # duplicate within this run
                ew.write_event(helper.new_event(
                    data=json.dumps(row),
                    time=evt_ms / 1000.0,
                    source=SOURCE,
                    sourcetype=SOURCETYPE,
                    index=helper.get_output_index(),
                ))
                total += 1
                if evt_ms > newest_ts:
                    newest_ts, newest_ids = evt_ms, {evt_id}
                elif evt_ms == newest_ts:
                    newest_ids.add(evt_id)
            _save_checkpoint(helper, stanza, newest_ts, newest_ids)
            if len(rows) < page_size:
                break
            page += 1
        start_ms = slice_hi + 1

    _save_checkpoint(helper, stanza, newest_ts, newest_ids)
    if not failed:
        _cp_write(helper, READ_TS_FMT.format(stanza=stanza), json.dumps({"ts": now_ms}))
    if failed:
        lg.error(f"run stopped at slice {slices} ({_utc(slice_lo)} -> {_utc(slice_hi)}): {failed}; "
                 f"{total} event(s) written, checkpoint={_utc(newest_ts)}, the next run resumes from there")
    else:
        lg.info(f"collected {total} events in {slices} slice(s); checkpoint={_utc(newest_ts)}")


# ===========================================================================
# Portal audit log (1.1.0)
#
# POST /api/sdcc/system/core/analytics/object/auditmessages, context header =
# Unified Account ID. Tested behaviour (December 2026), see docs/radware-api.md:
#   * a "modifiedTimestamp" range criterion filters by time: [from ms, to ms],
#     "from" inclusive and "to" exclusive. A "timestamp" criterion does not filter.
#   * "sort": "modifiedTimestamp:ASC" is honoured.
#   * "pageInstruction" pages by record id; "pageDescriptor.hasNext" ends a slice.
#   * a record can become visible some time after its modifiedTimestamp (three
#     hours seen once).
#   * Application Protection records are created when an operation starts and
#     carry a later modifiedTimestamp, so the portal stamps a record again.
#
# So a run does not read "from the newest record on". Every run reads again the
# whole reconcile window (default one day) before the previous run, and writes
# only the records it has not written before. The memory of written records is
# the key "<record id>|<modifiedTimestamp>", kept for the same window. A record
# that arrives late is found by a later run. If the portal ever updates a
# record, the new modifiedTimestamp makes it a new key and the updated record is
# written as a second event with the same _id.
# ===========================================================================
def _sane_ms(value) -> Optional[int]:
    """A number of epoch milliseconds between 1970 and 3000, else None (NaN, infinity, nonsense)."""
    try:
        ms = int(float(value))
    except (ValueError, OverflowError, TypeError):
        return None
    return ms if 0 <= ms < MAX_SANE_MS else None


def _iso_ms(value) -> Optional[int]:
    """Epoch milliseconds from an ISO-8601 time, or from a number of milliseconds."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return _sane_ms(value)
    txt = str(value).strip()
    if not txt:
        return None
    if re.match(r"^-?\d+(\.\d+)?$", txt):
        return _sane_ms(txt)
    m = _ISO_RE.match(txt)
    if not m:
        return None
    y, mo, d, hh, mm, ss, frac, tz = m.groups()
    try:
        secs = calendar.timegm((int(y), int(mo), int(d), int(hh), int(mm), int(ss), 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    if tz and tz != "Z":
        sign = -1 if tz[0] == "-" else 1
        digits = tz[1:].replace(":", "")
        secs -= sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)
    return _sane_ms(secs * 1000 + (int((frac + "000")[:3]) if frac else 0))


def _portal_id(row: Dict[str, Any]) -> str:
    for f in ("_id", "id"):
        v = row.get(f)
        if v not in (None, ""):
            return str(v)
    return hashlib.sha1(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest()


def _portal_key(row: Dict[str, Any]) -> str:
    """Identity of one version of a record: its id and its modification time."""
    version = row.get(PORTAL_TIME_FIELD)
    if version in (None, ""):
        version = row.get("timestamp")
    return f"{_portal_id(row)}|{'' if version is None else version}"


def _portal_ms(row: Dict[str, Any]) -> Optional[int]:
    ms = _iso_ms(row.get(PORTAL_TIME_FIELD))
    return ms if ms is not None else _iso_ms(row.get("timestamp"))


def _load_portal_state(helper, lg: _Log, stanza) -> Optional[Dict[str, Any]]:
    """{"read_ms", "floor_ms", "init_done", "keys": {key: ms}} or None when there is none.

    read_ms   - every record with a time before it was read at least once.
    floor_ms  - "keys" is complete from this time on; a run never reads before it.
    init_done - the initial look-back was read to the end at least once."""
    raw = _cp_read(helper, PORTAL_STATE_FMT.format(stanza=stanza))
    if raw in (None, ""):
        return None
    try:
        obj = raw if isinstance(raw, dict) else json.loads(str(raw))
        keys = {str(k): int(v) for k, v in dict(obj.get("keys") or {}).items()}
        read_ms = int(obj["read_ms"])
        return {"read_ms": read_ms, "floor_ms": int(obj.get("floor_ms", read_ms)),
                "init_done": bool(obj.get("init_done", True)), "keys": keys}
    except Exception as exc:
        # A state that cannot be read is not "no state": starting over would index records twice.
        raise CheckpointUnavailable(f"portal audit state of input '{stanza}' is unreadable ({exc}); "
                                    f"delete the KV store record '{PORTAL_STATE_FMT.format(stanza=stanza)}' "
                                    f"to start again from the initial look-back")


def _save_portal_state(helper, lg: _Log, stanza, read_ms: int, floor_ms: int, keys: Dict[str, int],
                       window_ms: int, init_done: bool, strays: Optional[Dict[str, int]] = None,
                       done_ms: Optional[int] = None) -> Tuple[Dict[str, int], int]:
    """Save the state. Returns (keys kept, floor_ms).

    Keys older than the next run can ask for are dropped. The exception is "strays": records
    the API returned for a period that their own time is not in (key -> end of that period).
    Their key is kept as long as the next run can ask for that period again.

    done_ms: every record with an earlier time was handled by this run. When more than
    MAX_PORTAL_KEYS records are remembered, the oldest of them before done_ms are dropped and
    floor_ms moves up to the same point, so the next runs do not read them again. The window
    gets shorter; no record is indexed twice."""
    keep_from = max(read_ms - window_ms, floor_ms)
    kept = {k: v for k, v in keys.items() if v >= keep_from or (strays is not None and strays.get(k, -1) > keep_from)}
    if len(kept) > MAX_PORTAL_KEYS:
        limit = read_ms if done_ms is None else done_ms
        old = sorted(v for v in kept.values() if v < limit)
        if old:
            cut = old[min(len(kept) - MAX_PORTAL_KEYS, len(old)) - 1] + 1
            kept = {k: v for k, v in kept.items() if v >= cut}
            if cut > floor_ms:
                floor_ms = cut
                lg.warning(f"more than {MAX_PORTAL_KEYS} audit records in the reconcile window; this input now "
                           f"reads again only from {_utc(cut)} on. A record with an earlier time that the API "
                           f"shows later is not collected")
    payload = {"v": 1, "read_ms": int(read_ms), "floor_ms": int(floor_ms),
               "init_done": bool(init_done), "keys": kept}
    _cp_write(helper, PORTAL_STATE_FMT.format(stanza=stanza), json.dumps(payload, separators=(",", ":")))
    return kept, floor_ms


def _portal_fetch_once(helper, lg: _Log, hdrs, lo: int, hi: int, size: int,
                       tout: int) -> Tuple[List[Dict[str, Any]], int, Optional[int]]:
    """One pass over lo <= modifiedTimestamp < hi. Returns (records, requests, announced total)."""
    rows: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    cursor: Optional[str] = None
    announced: Optional[int] = None
    requests = 0
    for _ in range(MAX_PAGES_PER_SLICE):
        page_instruction: Dict[str, Any] = {"size": size}
        if cursor:
            page_instruction.update({"id": cursor, "direction": "NEXT"})
        body = {
            "criteria": [{"key": PORTAL_TIME_FIELD, "value": [lo, hi]}],
            "projection": PORTAL_PROJECTION,
            "sort": f"{PORTAL_TIME_FIELD}:ASC",
            "pageInstruction": page_instruction,
        }
        data = _post(helper, lg, hdrs, body, tout, url=PORTAL_ENDPOINT, auth_hint=AUTH_HINT_PORTAL)
        requests += 1
        # The API answers every query, an empty period included, with a "documents" list and a
        # "pageDescriptor" object. Anything else is not "no records": the period is not read.
        if not isinstance(data.get("documents"), list) or not isinstance(data.get("pageDescriptor"), dict):
            raise RequestFailed("unexpected answer from the audit API (no 'documents' list or no "
                                "'pageDescriptor'); the period is read again by the next run")
        docs = [d for d in data["documents"] if isinstance(d, dict)]
        desc = data["pageDescriptor"]
        try:
            announced = int(desc.get("total"))
        except (TypeError, ValueError):
            pass
        fresh = 0
        for d in docs:
            k = _portal_key(d)
            if k in seen:
                continue
            seen.add(k)
            rows.append(d)
            fresh += 1
        more = bool(desc.get("hasNext")) if "hasNext" in desc else len(docs) >= size
        if not docs or not more:
            break
        if fresh == 0:
            raise RequestFailed("the audit API returned the same page again; paging stopped")
        cursor = docs[-1].get("_id") or docs[-1].get("id")
        if not cursor:
            raise RequestFailed("the audit API returned a record without an id; cannot ask for the next page")
        cursor = str(cursor)
    else:
        raise RequestFailed(f"more than {MAX_PAGES_PER_SLICE} pages in one slice; lower portal_chunk_minutes")
    return rows, requests, announced


def _portal_fetch(helper, lg: _Log, hdrs, lo: int, hi: int, size: int, tout: int) -> Tuple[List[Dict[str, Any]], int]:
    """Every record with lo <= modifiedTimestamp < hi. Returns (records, requests).

    When the API returns fewer records than the total it announces, the period is read again
    (PORTAL_READS passes in all) and the passes are merged."""
    merged: Dict[str, Dict[str, Any]] = {}
    requests = 0
    announced: Optional[int] = None
    for attempt in range(1, PORTAL_READS + 1):
        rows, n, announced = _portal_fetch_once(helper, lg, hdrs, lo, hi, size, tout)
        requests += n
        for row in rows:
            merged.setdefault(_portal_key(row), row)
        if announced is None or len(merged) >= announced:
            break
        if attempt < PORTAL_READS:
            lg.info(f"the audit API announced {announced} records for {_utc(lo)} -> {_utc(hi)} and returned "
                    f"{len(merged)}; reading the period again ({attempt + 1}/{PORTAL_READS})")
            time.sleep(PORTAL_REREAD_WAIT_SEC)
    else:
        lg.warning(f"the audit API announced {announced} records for {_utc(lo)} -> {_utc(hi)} and returned "
                   f"{len(merged)} in {PORTAL_READS} reads; what it returned is indexed. The next runs read "
                   f"the reconcile window again; a record of this period that is before that window and was "
                   f"not returned is not collected")
    return list(merged.values()), requests


def _collect_portal(helper, ew, lg: _Log, stanza: str, unified_id: str):
    """Portal audit log of the account: all services (logins, API keys, Application Protection...)."""
    page_size    = max(1, _int_arg(helper, lg, "portal_page_size", DEFAULT_PORTAL_PAGE_SIZE))
    timeout_sec  = _int_arg(helper, lg, "request_timeout", DEFAULT_TIMEOUT_SEC)
    chunk_min    = max(1, _int_arg(helper, lg, "portal_chunk_minutes", DEFAULT_PORTAL_CHUNK_MIN))
    window_min   = max(0, _int_arg(helper, lg, "reconcile_window_minutes", DEFAULT_RECONCILE_MIN))
    max_back_min = max(0, _int_arg(helper, lg, "max_backfill_minutes", DEFAULT_MAX_BACKFILL_MIN))
    init_lb_min  = _int_arg(helper, lg, "initial_lookback_minutes", DEFAULT_INITIAL_LOOKBACK_MIN)
    window_ms    = window_min * 60_000

    api_key = helper.get_arg("api_key")
    if not api_key:
        lg.error("API key missing; nothing to do")
        return
    if not HEX24_RE.match(unified_id):
        lg.warning(f"Unified Account ID '{unified_id[:8]}...' is not 24 hexadecimal characters; "
                   f"the API expects the Unified Account ID shown under Accounts > API Keys > "
                   f"Account ID Details (a wrong value produces HTTP 401)")
    hdrs = {
        "X-API-KEY":    api_key,
        "Context":      unified_id,
        "Content-Type": "application/json",
        "Accept":       "application/json",
        "User-Agent":   USER_AGENT,
    }

    now_ms = int(time.time() * 1000)
    state = _load_portal_state(helper, lg, stanza)
    keys: Dict[str, int] = {}

    if state is None:
        init_done = False
        if init_lb_min > 0:
            cutoff = now_ms - init_lb_min * 60_000
            lg.info(f"portal audit log: first run - initial look-back {init_lb_min} min")
        else:
            cutoff = now_ms - _safe_interval_sec(helper) * 1000
            lg.info(f"portal audit log: first run - starting from now (back-fill {_safe_interval_sec(helper)} s)")
        floor_ms = cutoff
        read_through = cutoff
        # An input that collected the Application Protection activity log before keeps that
        # checkpoint untouched. Nothing is taken from it: the portal audit log is read for the
        # whole look-back, so no record is left out. Application Protection changes of the
        # look-back period that the activity log already delivered are indexed once more, in
        # the portal format (source radware:cwaap:audit:portal).
        if _cp_read(helper, CHECKPOINT_FMT.format(stanza=stanza)) not in (None, ""):
            lg.info("portal audit log: this input collected the Application Protection activity log before; "
                    "Application Protection changes of the look-back period are indexed again in the portal "
                    f"format (source {PORTAL_SOURCE})")
        # Pin the start of the look-back now. A first run that fails (wrong key, no network)
        # is continued by the next run from the same start.
        keys, floor_ms = _save_portal_state(helper, lg, stanza, read_through, floor_ms, keys, window_ms, init_done)
    else:
        keys = dict(state["keys"])
        init_done = state["init_done"]
        floor_ms = state["floor_ms"]
        read_through = min(state["read_ms"], now_ms)
        # The maximum catch-up limits what is read after an outage. It never applies while the
        # initial look-back is unfinished, and never to the normal distance between two runs.
        cap_ms = max(max_back_min * 60_000, 2 * _safe_interval_sec(helper) * 1000)
        gap_ms = now_ms - read_through
        if init_done and gap_ms > cap_ms and floor_ms < now_ms - cap_ms:
            cutoff = now_ms - cap_ms
            lg.warning(f"the last complete read ended {gap_ms // 60_000} min ago, more than the maximum catch-up "
                       f"of {cap_ms // 60_000} min - audit records between {_utc(read_through)} and {_utc(cutoff)} "
                       f"are skipped. Raise Maximum catch-up (minutes) to collect them")
            floor_ms = cutoff
            read_through = cutoff
        else:
            cutoff = max(read_through - window_ms, floor_ms)

    end_ms = now_ms + PORTAL_FUTURE_MS      # a clock behind the API's must not hide the newest records
    lg.info(f"portal audit log: reading {_utc(cutoff)} -> now ({len(keys)} record(s) remembered)")

    total = skipped = requests = slices = since_save = 0
    strays: Dict[str, int] = {}             # records returned for a period their time is not in
    failed: Optional[str] = None
    lo = cutoff
    slice_hi = cutoff
    while lo < end_ms:
        slice_hi = min(lo + chunk_min * 60_000, end_ms)
        slices += 1
        try:
            rows, n = _portal_fetch(helper, lg, hdrs, lo, slice_hi, page_size, timeout_sec)
            requests += n
        except RequestFailed as exc:
            failed = str(exc)
            break
        timed = []
        for row in rows:
            ms = _portal_ms(row)
            timed.append((ms if ms is not None else now_ms, _portal_key(row), row))
        timed.sort(key=lambda t: (t[0], t[1]))
        strays.update({t[1]: slice_hi for t in timed if not lo <= t[0] < slice_hi})
        for evt_ms, key, row in timed:
            if key in keys:
                skipped += 1
                continue
            ew.write_event(helper.new_event(
                data=json.dumps(row),
                time=evt_ms / 1000.0,
                source=PORTAL_SOURCE,
                sourcetype=SOURCETYPE,
                index=helper.get_output_index(),
            ))
            keys[key] = evt_ms
            total += 1
            since_save += 1
            if since_save >= SAVE_EVERY_EVENTS:
                # records are handled oldest first: everything before this one is done
                keys, floor_ms = _save_portal_state(helper, lg, stanza, read_through, floor_ms, keys, window_ms,
                                                    init_done, strays, done_ms=min(evt_ms, slice_hi))
                since_save = 0
        read_through = max(read_through, min(slice_hi, now_ms))
        if slice_hi >= end_ms:
            init_done = True
        keys, floor_ms = _save_portal_state(helper, lg, stanza, read_through, floor_ms, keys, window_ms,
                                            init_done, strays, done_ms=slice_hi)
        since_save = 0
        lo = slice_hi

    note = f"{skipped} already indexed"
    if failed:
        lg.error(f"portal audit log: run stopped at slice {slices} ({_utc(lo)} -> {_utc(slice_hi)}): {failed}; "
                 f"{total} event(s) written ({note}); the next run resumes from there")
    else:
        lg.info(f"portal audit log: collected {total} events ({note}) in {slices} slice(s), "
                f"{requests} request(s); read through {_utc(read_through)}")
