"""Offline behaviour tests for the Radware CWAAP Audit Log Collector module.

Runs against mocked HTTP responses only; no network access.
Override the module under test with COLLECTOR_MODULE_PATH (for example the
copy inside the ucc-gen build output).
"""
import importlib.util
import json
import os
import time
from pathlib import Path

MODULE_PATH = Path(os.environ.get("COLLECTOR_MODULE_PATH") or (
    Path(__file__).resolve().parent.parent / "package" / "bin" / "input_module_cwaap_audit.py"))

spec = importlib.util.spec_from_file_location("collector", MODULE_PATH)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

URL = collector.AUDIT_ENDPOINT
APID = "12345678-abcd-4def-8123-456789abcdef"

# no real sleeping in retry / rate-limit paths
sleeps = []
collector.time.sleep = lambda s: sleeps.append(s)


class Response:
    def __init__(self, data=None, status=200, text="", headers=None):
        self._data = data if data is not None else {}
        self.status_code = status
        self.text = text
        self.headers = headers or {}

    def json(self):
        return self._data


class EventWriter:
    def __init__(self):
        self.events = []

    def write_event(self, event):
        self.events.append(event)


class Helper:
    """Minimal stand-in for the runtime helper.

    `responses` is either a dict envelope served on the first request (later
    requests get an empty envelope) or a callable(body, call_index) -> Response."""

    def __init__(self, responses, checkpoints=None, stanza="test", **args):
        self.responses = responses
        self.calls = 0
        self.checkpoints = dict(checkpoints or {})
        self.stanza = stanza
        self.args = {"account_id": APID, "api_key": "secret", "initial_lookback_minutes": None,
                     "max_backfill_minutes": None, "page_size": None, "request_timeout": None,
                     "backfill_chunk_minutes": None}
        self.args.update(args)
        self.payloads, self.headers = [], []
        self.infos, self.warnings, self.errors = [], [], []

    def get_log_level(self): return "INFO"
    def set_log_level(self, _): pass
    def get_input_stanza_names(self): return [self.stanza]
    def get_arg(self, name): return self.args.get(name)
    def get_interval(self): return 300
    def get_output_index(self): return "cwaap"
    def get_check_point(self, name): return self.checkpoints.get(name)
    def save_check_point(self, name, value): self.checkpoints[name] = value
    def new_event(self, **kwargs): return kwargs
    def log_debug(self, _): pass
    def log_info(self, msg): self.infos.append(msg)
    def log_warning(self, msg): self.warnings.append(msg)
    def log_error(self, msg): self.errors.append(msg)

    def send_http_request(self, url, method, payload, headers=None, **_):
        assert url == URL and method == "POST"
        body = json.loads(payload)
        self.payloads.append(body)
        self.headers.append(headers)
        idx = self.calls
        self.calls += 1
        if callable(self.responses):
            return self.responses(body, idx)
        return Response(self.responses if idx == 0 else {"userActivityLogs": []})


class Definition:
    def __init__(self, **p):
        self.parameters = p


def check(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}{('  -- ' + str(detail)) if detail else ''}")
    results.append(bool(cond))


def rec(ts, tid, **extra):
    base = {"startDate": ts, "trackingId": tid, "userEmail": "admin@example.com",
            "processTypeText": "Application settings changed", "status": "SUCCEEDED",
            "userIp": "203.0.113.10", "userCountry": "IL", "activityType": "UPDATE",
            "userAgent": "Mozilla/5.0"}
    base.update(extra)
    return base


def env(rows):
    return {"userActivityLogs": rows, "metaData": {"totalHits": len(rows)}}


def run(helper):
    w = EventWriter()
    collector.collect_events(helper, w)
    return w


def cp_of(helper, stanza="test"):
    return json.loads(helper.checkpoints[f"{stanza}:audit:last_ts"])


def lower(helper, i=0):
    return helper.payloads[i]["criteria"][0]["lower"]


results = []
now_ms = int(time.time() * 1000)
same_ts = now_ms - 60_000
rows3 = env([rec(same_ts, "a"), rec(same_ts, "b"), rec(same_ts, "c")])

# --- 1. events sharing one timestamp -------------------------------------------------------
h = Helper(rows3)
w = run(h)
check("three events with one startDate all indexed", len(w.events) == 3,
      [json.loads(e["data"])["trackingId"] for e in w.events])
check("checkpoint stores ts + ids", cp_of(h)["ts"] == same_ts and sorted(cp_of(h)["ids"]) == ["a", "b", "c"], cp_of(h))
check("event fields: source/sourcetype/index/_time",
      all(e["source"] == "radware:cwaap:audit" and e["sourcetype"] == "radware:cwaap:audit"
          and e["index"] == "cwaap" for e in w.events) and w.events[0]["time"] == same_ts / 1000.0)
check("event data is the raw JSON record", json.loads(w.events[0]["data"])["userEmail"] == "admin@example.com")
check("request headers carry X-API-KEY and Context",
      h.headers[0]["X-API-KEY"] == "secret" and h.headers[0]["Context"] == APID
      and h.headers[0]["User-Agent"].startswith("TA-radware-cwaap-audit-collector/"), h.headers[0])
crit, order, pag = h.payloads[0]["criteria"][0], h.payloads[0]["order"][0], h.payloads[0]["pagination"]
check("payload filters on startDate, inclusive both ends, ASC, no sortingType",
      crit["field"] == "startDate" and crit["includeLower"] and crit["includeUpper"]
      and order == {"type": "Order", "order": "ASC", "field": "startDate"} and pag == {"page": 0, "size": 200}, h.payloads[0])

# --- 2. resume ---------------------------------------------------------------------------
h2 = Helper(rows3, checkpoints=h.checkpoints)
w2 = run(h2)
check("re-run with checkpoint indexes 0 duplicates", len(w2.events) == 0, len(w2.events))
check("re-run query starts at the checkpoint ts (inclusive)", lower(h2) == same_ts)
h3 = Helper(env(rows3["userActivityLogs"] + [rec(same_ts, "d")]), checkpoints=h.checkpoints)
w3 = run(h3)
check("late record at checkpoint ts with new id indexed exactly once",
      len(w3.events) == 1 and json.loads(w3.events[0]["data"])["trackingId"] == "d")
check("checkpoint ids grow to include the late record", sorted(cp_of(h3)["ids"]) == ["a", "b", "c", "d"])
h4 = Helper(env([]), checkpoints={"test:audit:last_ts": str(same_ts - 5_000)})
run(h4)
check("bare-integer checkpoint accepted", lower(h4) == same_ts - 5_000)
h4b = Helper(env([]), checkpoints={"test:audit:last_ts": "garbage"})
run(h4b)
check("unreadable checkpoint ignored with a warning, run continues",
      any("unreadable" in m for m in h4b.warnings) and len(h4b.payloads) >= 1)

# --- 3. first run / look-back ------------------------------------------------------------
h5 = Helper(env([]))
run(h5)
check("first run without a value uses the default 1-day look-back", abs(lower(h5) - (now_ms - 1440 * 60_000)) < 5_000
      and any("initial look-back 1440" in m for m in h5.infos))
h6 = Helper(env([]), initial_lookback_minutes="43200")
run(h6)
check("30-day look-back honoured on the first run WITHOUT raising max catch-up",
      abs(lower(h6) - (now_ms - 43200 * 60_000)) < 5_000 and not any("exceeds" in m for m in h6.warnings), len(h6.payloads))
check("30-day look-back sliced into 30 one-day requests", len(h6.payloads) == 30, len(h6.payloads))
h7 = Helper(env([]), checkpoints={"test:audit:last_ts": str(same_ts - 5_000)}, initial_lookback_minutes="43200")
run(h7)
check("look-back ignored when a checkpoint exists", lower(h7) == same_ts - 5_000)
h8 = Helper(env([]), initial_lookback_minutes="0")
run(h8)
check("look-back 0 starts from now (interval back-fill)", abs(lower(h8) - (now_ms - 300_000)) < 5_000
      and any("starting from now" in m for m in h8.infos))
h8b = Helper(env([]), initial_lookback_minutes="abc")
run(h8b)
check("non-numeric look-back falls back to the default with a warning",
      abs(lower(h8b) - (now_ms - 1440 * 60_000)) < 5_000 and any("not a whole number" in m for m in h8b.warnings))

# --- 4. steady-state catch-up cap and API horizon ---------------------------------------
old_cp = now_ms - 3 * 1440 * 60_000
h9 = Helper(env([]), checkpoints={"test:audit:last_ts": json.dumps({"ts": old_cp, "ids": ["x"]})})
run(h9)
check("gap larger than max catch-up (1 day) is clamped with a warning",
      abs(lower(h9) - (now_ms - 1440 * 60_000)) < 5_000 and any("exceeds the maximum catch-up" in m for m in h9.warnings))
h9b = Helper(env([]), checkpoints={"test:audit:last_ts": json.dumps({"ts": old_cp, "ids": ["x"]})}, max_backfill_minutes="10080")
run(h9b)
check("raising max catch-up lets the 3-day gap be collected fully", lower(h9b) == old_cp and len(h9b.payloads) in (3, 4), len(h9b.payloads))
h10 = Helper(env([]), initial_lookback_minutes="144000")
run(h10)
floor = now_ms - (100 * 1440 - 60) * 60_000
check("100-day look-back clamped to the API horizon minus one hour, with a warning",
      abs(lower(h10) - floor) < 5_000 and any("100 days" in m for m in h10.warnings))

# --- 5. slicing and pagination -----------------------------------------------------------
h11 = Helper(env([]), initial_lookback_minutes="4320")
run(h11)
check("3-day look-back costs 3 requests (one-day slices)", len(h11.payloads) == 3, len(h11.payloads))
h11b = Helper(env([]), initial_lookback_minutes="120", backfill_chunk_minutes="60")
run(h11b)
check("explicit slice size overrides the default", len(h11b.payloads) == 2, len(h11b.payloads))
check("slices are contiguous and non-overlapping",
      h11b.payloads[1]["criteria"][0]["lower"] == h11b.payloads[0]["criteria"][0]["upper"] + 1)
page_rows = [rec(same_ts - 10_000 + i, f"p{i}") for i in range(5)]
def paged(body, idx):
    size = body["pagination"]["size"]
    page = body["pagination"]["page"]
    return Response(env(page_rows[page * size:(page + 1) * size]))
h12 = Helper(paged, page_size="2")
w12 = run(h12)
check("pagination walks every page (5 records, page size 2 -> 3 pages, 5 events)",
      len(w12.events) == 5 and [p["pagination"]["page"] for p in h12.payloads] == [0, 1, 2], len(w12.events))
check("checkpoint at the newest record after paging", cp_of(h12)["ts"] == same_ts - 10_000 + 4 and cp_of(h12)["ids"] == ["p4"])
h13 = Helper(env([{"startDate": same_ts, "x": 1}, {"startDate": same_ts, "x": 2}]))
w13 = run(h13)
check("records without trackingId are indexed via a content hash (no collapse)", len(w13.events) == 2)
h13b = Helper({"userActivityLogs": [{"row": rec(same_ts, "wrapped")}]})
w13b = run(h13b)
check("records wrapped in {'row': ...} are unwrapped", len(w13b.events) == 1 and json.loads(w13b.events[0]["data"])["trackingId"] == "wrapped")
h13c = Helper(env([rec("not-a-number", "badts")]))
w13c = run(h13c)
check("record with an unparsable startDate still indexed (slice end used as _time)", len(w13c.events) == 1)

# --- 6. error handling -------------------------------------------------------------------
h14 = Helper(lambda b, i: Response({}, 401, ""), initial_lookback_minutes="4320")
w14 = run(h14)
check("HTTP 401 stops the run after one request and logs an actionable error",
      len(w14.events) == 0 and len(h14.payloads) == 1 and any("401" in m and "Application Protection ID" in m for m in h14.errors), h14.errors[:1])
check("checkpoint after a failed first run stays at the look-back start (nothing skipped)",
      abs(cp_of(h14)["ts"] - (now_ms - 4320 * 60_000)) < 5_000)
h15 = Helper(lambda b, i: Response({}, 403, '{"message":"Api Key is disabled"}'))
run(h15)
check("HTTP 403 body surfaced in the error", any("Api Key is disabled" in m for m in h15.errors))
h16 = Helper(lambda b, i: Response({}, 400, '{"error":"max days: 100"}'))
run(h16)
check("HTTP 400 body surfaced in the error", any("max days: 100" in m for m in h16.errors))
# slice 2 of 3 fails: slice 1 events written, slice 3 never requested, checkpoint stays in slice 1
day = 1440 * 60_000
s1_ts = now_ms - 3 * day + 3_600_000
s3_ts = now_ms - 3_600_000
def fail_second(body, i):
    lo, up = body["criteria"][0]["lower"], body["criteria"][0]["upper"]
    if lo <= s1_ts <= up:
        return Response(env([rec(s1_ts, "s1")]))
    if lo <= s3_ts <= up:
        return Response(env([rec(s3_ts, "s3")]))
    return Response({}, 503, "upstream")          # the middle slice keeps failing
h17 = Helper(fail_second, initial_lookback_minutes="4320")
w17 = run(h17)
check("persistent 5xx on slice 2 stops the run; slice 1 indexed, slice 3 not requested",
      [json.loads(e["data"])["trackingId"] for e in w17.events] == ["s1"] and len(h17.payloads) == 1 + (collector.MAX_RETRIES + 1),
      (len(w17.events), len(h17.payloads)))
check("checkpoint not advanced past the failed slice", cp_of(h17)["ts"] == s1_ts and cp_of(h17)["ids"] == ["s1"])
check("stopped run logged as error with resume hint", any("run stopped" in m and "resumes" in m for m in h17.errors))
# the next run (API healthy again) picks up slices 2 and 3 with zero duplicates
def healthy(body, i):
    lo, up = body["criteria"][0]["lower"], body["criteria"][0]["upper"]
    return Response(env([r for r in (rec(s1_ts, "s1"), rec(s3_ts, "s3")) if lo <= r["startDate"] <= up]))
h17b = Helper(healthy, checkpoints=h17.checkpoints, max_backfill_minutes="10080")
w17b = run(h17b)
check("next run resumes from the checkpoint and indexes only the missing record",
      [json.loads(e["data"])["trackingId"] for e in w17b.events] == ["s3"] and lower(h17b) == s1_ts)
sleeps.clear()
def flaky(body, i):
    return Response({}, 502, "bad gateway") if i == 0 else Response(env([rec(same_ts, "ok")]))
h18 = Helper(flaky)
w18 = run(h18)
check("transient 5xx retried with back-off and then succeeds", len(w18.events) == 1 and sleeps == [2.0], sleeps)
sleeps.clear()
def limited(body, i):
    return Response({}, 429, "", {"Retry-After": "7"}) if i == 0 else Response(env([rec(same_ts, "ok")]))
h19 = Helper(limited)
w19 = run(h19)
check("HTTP 429 honours Retry-After and continues", len(w19.events) == 1 and sleeps == [7] and any("429" in m for m in h19.warnings), sleeps)
def boom(body, i):
    raise ConnectionError("dns failure")
h20 = Helper(boom)
w20 = run(h20)
check("connection errors retried then the run stops with 'max retries'",
      len(h20.payloads) == collector.MAX_RETRIES + 1 and any("max retries" in m for m in h20.errors))

# --- 7. stanza names and account id --------------------------------------------------------
class StringStanza(Helper):
    def get_input_stanza_names(self): return "prod_audit"
h21 = StringStanza(rows3)
run(h21)
check("plain-string stanza name keyed in full", "prod_audit:audit:last_ts" in h21.checkpoints, list(h21.checkpoints))
h22 = Helper(rows3, stanza="cwaap_audit://prod")
run(h22)
check("scheme prefix stripped from stanza name", "prod:audit:last_ts" in h22.checkpoints, list(h22.checkpoints))
h23 = Helper(rows3, account_id="0123456789abcdef01234567")
run(h23)
check("non-UUID Application Protection ID produces a warning (still attempted)",
      any("not a UUID" in m for m in h23.warnings) and len(h23.payloads) == 1)
check("UUID Application Protection ID produces no such warning", not any("not a UUID" in m for m in h.warnings))
h24 = Helper(rows3, api_key=None)
w24 = run(h24)
check("missing API key: no request, error logged", len(h24.payloads) == 0 and h24.errors)

# --- 8. validate_input -------------------------------------------------------------------
def rejects(**p):
    try:
        collector.validate_input(None, Definition(**p))
        return None
    except ValueError as exc:
        return str(exc)
check("validate: minimal valid input accepted", rejects(account_id=APID, api_key="k") is None)
check("validate: masked key from the UCC handler accepted", rejects(account_id=APID, api_key="******", initial_lookback_minutes="43200") is None)
check("validate: missing Application Protection ID rejected", "Application Protection ID" in (rejects(account_id="", api_key="k") or ""))
check("validate: missing API key rejected", "API Key" in (rejects(account_id=APID, api_key="") or ""))
check("validate: look-back above 100 days rejected", "144000" in (rejects(account_id=APID, api_key="k", initial_lookback_minutes="144001") or ""))
check("validate: non-numeric look-back rejected", "whole number" in (rejects(account_id=APID, api_key="k", initial_lookback_minutes="1d") or ""))
check("validate: negative catch-up rejected", rejects(account_id=APID, api_key="k", max_backfill_minutes="-5") is not None)

print()
print(f"{sum(results)}/{len(results)} checks passed")
raise SystemExit(0 if all(results) else 1)
