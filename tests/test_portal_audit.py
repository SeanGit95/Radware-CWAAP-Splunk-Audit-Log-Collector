"""Offline behaviour tests for version 1.1.0 of the collector module:

  * the portal audit log (Unified Account ID), all of it
  * the fixes to the Application Protection activity log path (checkpoint store
    failures, rate limit sent as HTTP 400, quiet periods)
  * input validation with the two IDs

Runs against a simulated API only; no network access. The clock is simulated
too, so a test can run the collector many times "five minutes apart".
tests/test_audit_collector.py holds the 1.0.0 checks and is unchanged.

Override the module under test with COLLECTOR_MODULE_PATH (for example the
copy inside the ucc-gen build output).
"""
import importlib.util
import json
import os
import random
from datetime import datetime, timezone
from pathlib import Path

MODULE_PATH = Path(os.environ.get("COLLECTOR_MODULE_PATH") or (
    Path(__file__).resolve().parent.parent / "package" / "bin" / "input_module_cwaap_audit.py"))

spec = importlib.util.spec_from_file_location("collector_portal", MODULE_PATH)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

PORTAL_URL = collector.PORTAL_ENDPOINT
ACTIVITY_URL = collector.AUDIT_ENDPOINT
UNIFIED = "0123456789abcdef01234567"
APID = "12345678-abcd-4def-8123-456789abcdef"
MIN = 60_000
HOUR = 60 * MIN
DAY = 24 * HOUR


class Clock:
    """Stands in for the time module inside the collector."""

    def __init__(self, start_ms):
        self.ms = start_ms
        self.sleeps = []

    def time(self):
        return self.ms / 1000.0

    def sleep(self, seconds):
        self.sleeps.append(seconds)

    def advance(self, ms):
        self.ms += ms


T0 = 1_797_000_000_000                     # a fixed "now" (December 2026)
clock = Clock(T0)
collector.time = clock


def iso(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


class Response:
    def __init__(self, data=None, status=200, text="", headers=None):
        self._data = data if data is not None else {}
        self.status_code = status
        self.text = text
        self.headers = headers or {}

    def json(self):
        return self._data


class Portal:
    """Simulated auditmessages API, built from the behaviour measured on the real one:

    a [from, to) range on modifiedTimestamp, sort modifiedTimestamp:ASC, paging by record
    id, only _id without a projection. A record can become visible later than its time."""

    def __init__(self):
        self.docs = []
        self.seq = 0

    def add(self, mod_ms, visible_ms=None, _id=None, **fields):
        self.seq += 1
        doc = {"_id": _id or f"{self.seq:024x}", "modifiedTimestamp": iso(mod_ms), "timestamp": mod_ms,
               "serviceType": "SYSTEM", "action": "LOGIN", "entityTypeAlias": "User",
               "userName": "admin@example.com", "address": "203.0.113.10", "countryCode": "IL",
               "description": "admin@example.com logged in", "status": "COMPLETED", "type": "AUDIT"}
        doc.update(fields)
        self.docs.append({"doc": doc, "mod": mod_ms, "visible": mod_ms if visible_ms is None else visible_ms})
        return doc

    def visible(self, now_ms, lo=None, hi=None):
        out = [d for d in self.docs if d["visible"] <= now_ms
               and (lo is None or d["mod"] >= lo) and (hi is None or d["mod"] < hi)]
        return sorted(out, key=lambda d: (d["mod"], d["doc"]["_id"]))

    def handle(self, body, now_ms):
        lo = hi = None
        for c in body.get("criteria") or []:
            if c.get("key") == "modifiedTimestamp":
                lo, hi = c["value"]
        assert body.get("sort") == "modifiedTimestamp:ASC", body.get("sort")
        rows = self.visible(now_ms, lo, hi)
        pi = body.get("pageInstruction") or {}
        size = int(pi.get("size", 20))
        start = 0
        if pi.get("id"):
            assert pi.get("direction") == "NEXT"
            ids = [d["doc"]["_id"] for d in rows]
            start = ids.index(pi["id"]) + 1 if pi["id"] in ids else len(ids)
        page = rows[start:start + size]
        proj = body.get("projection")
        docs = []
        for d in page:
            doc = d["doc"]
            docs.append({k: v for k, v in doc.items() if k == "_id" or (proj and k in proj)})
        return Response({"documents": docs,
                         "pageDescriptor": {"total": len(rows), "pageSize": size,
                                            "hasNext": start + size < len(rows), "hasPrev": start > 0}})


class EventWriter:
    def __init__(self, fail_at=None):
        self.events = []
        self.fail_at = fail_at

    def write_event(self, event):
        if self.fail_at is not None and len(self.events) >= self.fail_at:
            raise BrokenPipeError("splunkd closed the stream")
        self.events.append(event)


class Helper:
    """Stand-in for the runtime helper, with switchable failures.

    portal      - a Portal, or a callable(body, call_index) -> Response
    activity    - a callable(body, call_index) -> Response for the activity-log endpoint
    kv_read_ok / kv_write_ok - callables(key) -> bool; False makes the store raise"""

    def __init__(self, portal=None, activity=None, checkpoints=None, stanza="test", **args):
        self.portal = portal
        self.activity = activity
        self.checkpoints = checkpoints if checkpoints is not None else {}
        self.stanza = stanza
        self.args = {"unified_account_id": UNIFIED, "account_id": None, "api_key": "secret",
                     "initial_lookback_minutes": None, "max_backfill_minutes": None}
        self.args.update(args)
        self.calls = []                      # (url, body, headers)
        self.infos, self.warnings, self.errors = [], [], []
        self.kv_read_ok = lambda key: True
        self.kv_write_ok = lambda key: True
        self.kv_writes = 0
        self.interval = 300

    def get_log_level(self): return "INFO"
    def set_log_level(self, _): pass
    def get_input_stanza_names(self): return [self.stanza]
    def get_arg(self, name): return self.args.get(name)
    def get_interval(self): return self.interval
    def get_output_index(self): return "cwaap"
    def new_event(self, **kwargs): return kwargs
    def log_debug(self, _): pass
    def log_info(self, msg): self.infos.append(msg)
    def log_warning(self, msg): self.warnings.append(msg)
    def log_error(self, msg): self.errors.append(msg)

    def get_check_point(self, name):
        if not self.kv_read_ok(name):
            raise collector.CheckpointUnavailable(f"checkpoint read failed for '{name}': HTTP 503 KV store initializing")
        return self.checkpoints.get(name)

    def save_check_point(self, name, value):
        if not self.kv_write_ok(name):
            raise RuntimeError("HTTP 503 KV store is not ready")
        self.kv_writes += 1
        self.checkpoints[name] = value

    def send_http_request(self, url, method, payload, headers=None, **_):
        assert method == "POST"
        body = json.loads(payload)
        idx = len(self.calls)
        self.calls.append((url, body, headers))
        if url == PORTAL_URL:
            if callable(self.portal):
                return self.portal(body, idx)
            return self.portal.handle(body, clock.ms)
        if url == ACTIVITY_URL:
            if self.activity is None:
                return Response({"userActivityLogs": []})
            return self.activity(body, idx)
        raise AssertionError(f"unexpected URL {url}")

    def urls(self):
        return [c[0] for c in self.calls]


class Definition:
    def __init__(self, **p):
        self.parameters = p


results = []


def check(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}{('  -- ' + str(detail)) if detail else ''}")
    results.append(bool(cond))


def run(helper, writer=None):
    w = writer or EventWriter()
    collector.collect_events(helper, w)
    return w


def ids(writer):
    return [json.loads(e["data"])["_id"] for e in writer.events]


def state_of(helper, stanza="test"):
    return json.loads(helper.checkpoints.get(f"{stanza}:portal:state") or '{"read_ms": null, "keys": {}}')


def reset_clock():
    clock.ms = T0
    clock.sleeps.clear()


def crit(call):
    return call[1]["criteria"][0]["value"]


# --- P1. first run ---------------------------------------------------------------------------------
reset_clock()
p = Portal()
login = p.add(T0 - 5 * HOUR)
logout = p.add(T0 - 4 * HOUR, action="LOGOUT", description="admin@example.com logged out")
key = p.add(T0 - 3 * HOUR, serviceType="CDDOS", action="CREATE", entityTypeAlias="AccountKey",
            description="test has been created")
waf = p.add(T0 - 2 * HOUR, serviceType="CWAF", action="UPDATE", entityTypeAlias="APPLICATION",
            description="performed APPLY on security policy", timestamp=T0 - HOUR)
failed = p.add(T0 - 1 * HOUR, status="FAILED", description="login failed")
too_old = p.add(T0 - 2 * DAY)
h = Helper(p)
w = run(h)
check("first run indexes every record of the look-back, oldest first",
      ids(w) == [d["_id"] for d in (login, logout, key, waf, failed)], ids(w))
check("record older than the look-back is not indexed", too_old["_id"] not in ids(w))
check("logins, logouts, API key changes and Application Protection changes are all in",
      [json.loads(e["data"])["action"] for e in w.events] == ["LOGIN", "LOGOUT", "CREATE", "UPDATE", "LOGIN"]
      and [json.loads(e["data"])["serviceType"] for e in w.events] == ["SYSTEM", "SYSTEM", "CDDOS", "CWAF", "SYSTEM"])
check("event source is the portal source; sourcetype and index as for 1.0.0",
      all(e["source"] == "radware:cwaap:audit:portal" and e["sourcetype"] == "radware:cwaap:audit"
          and e["index"] == "cwaap" for e in w.events))
check("_time is the record's modifiedTimestamp",
      [e["time"] for e in w.events] == [(T0 - n * HOUR) / 1000.0 for n in (5, 4, 3, 2, 1)])
raw = json.loads(w.events[3]["data"])
check("event data is the raw API record (description, userName, address, status, timestamp kept)",
      raw == {k: v for k, v in waf.items()}, raw)
check("only the portal audit endpoint is called", set(h.urls()) == {PORTAL_URL}, set(h.urls()))
url, body, hdrs = h.calls[0]
check("request headers carry X-API-KEY and the Unified Account ID as Context",
      hdrs["X-API-KEY"] == "secret" and hdrs["Context"] == UNIFIED and hdrs["Content-Type"] == "application/json"
      and hdrs["User-Agent"].endswith("/1.1.0"), hdrs)
check("request asks for every documented field (without a projection the API returns only ids)",
      set(["id", "accountName", "accountId", "address", "countryName", "countryCode", "action", "userName",
           "timestamp", "entityTypeAlias", "entityTypeDescription", "entityName", "serviceType", "entityId",
           "description", "userAgent", "status", "filePath", "modifiedTimestamp"]) <= set(body.get("projection") or []))
check("request does not ask for context (large, can hold sensitive settings)", "context" not in body["projection"])
check("request filters on modifiedTimestamp from the look-back start to one day ahead, sorted oldest first",
      body["criteria"] == [{"key": "modifiedTimestamp", "value": [T0 - DAY, T0 + DAY]}]
      and body["sort"] == "modifiedTimestamp:ASC" and body["pageInstruction"] == {"size": 500},
      {k: v for k, v in body.items() if k != "projection"})
check("one request is enough for a normal day", len(h.calls) == 1, len(h.calls))
st = state_of(h)
check("state remembers the five records and how far the run read",
      st["read_ms"] == T0 and st["floor_ms"] == T0 - DAY and st["init_done"] is True and len(st["keys"]) == 5, st)
check("the 1.0.0 checkpoint key is not created by a portal input", "test:audit:last_ts" not in h.checkpoints)
check("no warning and no error on a clean run", not h.warnings and not h.errors, (h.warnings, h.errors))

# --- P2. next runs ---------------------------------------------------------------------------------
clock.advance(5 * MIN)
w2 = run(h)
check("second run indexes nothing again", len(w2.events) == 0, ids(w2))
check("second run reads the reconcile window again (one day before the previous read)",
      crit(h.calls[-1]) == [T0 - DAY, T0 + 5 * MIN + DAY], crit(h.calls[-1]))
clock.advance(5 * MIN)
new1 = p.add(clock.ms - MIN, action="LOGOUT")
w3 = run(h)
check("a new record is indexed exactly once", ids(w3) == [new1["_id"]])
clock.advance(5 * MIN)
check("and not again on the run after", ids(run(h)) == [])

# --- P3. records that become visible late -------------------------------------------------------------
late = p.add(clock.ms - 3 * HOUR, visible_ms=clock.ms + MIN, description="arrived three hours late")
clock.advance(5 * MIN)
w = run(h)
check("a record that appears three hours after its time is indexed (older than records already indexed)",
      ids(w) == [late["_id"]], ids(w))
clock.advance(5 * MIN)
check("the late record is not indexed twice", ids(run(h)) == [])
very_late = p.add(clock.ms - 2 * DAY, visible_ms=clock.ms + MIN)
clock.advance(5 * MIN)
check("a record that appears later than the reconcile window (one day) is outside what a run reads",
      ids(run(h)) == [])
reset_clock()
p = Portal()
h = Helper(p, reconcile_window_minutes="4320")
run(h)
very_late = p.add(clock.ms - 2 * DAY, visible_ms=clock.ms + MIN)
clock.advance(5 * MIN)
check("reconcile_window_minutes=4320: the first run pins the start, so two-day-old late record needs a "
      "look-back that covers it", ids(run(h)) == [])
reset_clock()
p = Portal()
h = Helper(p, reconcile_window_minutes="4320", initial_lookback_minutes="10080")
run(h)
very_late = p.add(clock.ms - 2 * DAY, visible_ms=clock.ms + MIN)
clock.advance(5 * MIN)
check("with a wider reconcile window a record two days late is indexed", ids(run(h)) == [very_late["_id"]])

# --- P4. paging and equal times ------------------------------------------------------------------------
reset_clock()
p = Portal()
expected = []
for n in range(1205):
    # blocks of seven records share one millisecond, so page boundaries fall inside a block
    expected.append(p.add(T0 - 20 * HOUR + (n // 7) * 1000)["_id"])
h = Helper(p)
w = run(h)
check("1205 records with a page size of 500: three requests", len(h.calls) == 3, len(h.calls))
check("every one of the 1205 records indexed exactly once, in order",
      ids(w) == expected, (len(ids(w)), len(set(ids(w)))))
check("the next page is asked for by the id of the last record",
      h.calls[1][1]["pageInstruction"] == {"size": 500, "id": expected[499], "direction": "NEXT"}
      and h.calls[2][1]["pageInstruction"]["id"] == expected[999], h.calls[1][1]["pageInstruction"])
clock.advance(5 * MIN)
check("1205 records: nothing indexed again on the next run", len(run(h).events) == 0)
check("state remembers all 1205 records of the window", len(state_of(h)["keys"]) == 1205)
reset_clock()
p = Portal()
for n in range(23):
    p.add(T0 - HOUR + n)
h = Helper(p, portal_page_size="5")
w = run(h)
check("portal_page_size=5: 23 records in five requests, all indexed", len(h.calls) == 5 and len(set(ids(w))) == 23,
      (len(h.calls), len(ids(w))))

# --- P5. a record the portal updates -------------------------------------------------------------------
reset_clock()
p = Portal()
first = p.add(T0 - HOUR, _id="a" * 24, status="IN_PROGRESS")
h = Helper(p)
run(h)
clock.advance(5 * MIN)
p.docs[0]["doc"] = dict(first, status="COMPLETED", modifiedTimestamp=iso(clock.ms - MIN))
p.docs[0]["mod"] = clock.ms - MIN
p.docs[0]["visible"] = clock.ms - MIN
w = run(h)
check("a record updated by the portal is indexed again with its new content and the same _id",
      [(json.loads(e["data"])["_id"], json.loads(e["data"])["status"]) for e in w.events] == [("a" * 24, "COMPLETED")])
clock.advance(5 * MIN)
check("the updated record is not indexed a third time", ids(run(h)) == [])

# --- P6. long look-back in slices ----------------------------------------------------------------------
reset_clock()
p = Portal()
spread = [p.add(T0 - d * DAY - HOUR)["_id"] for d in range(29, -1, -1)]      # one record a day, 30 days
h = Helper(p, initial_lookback_minutes="43200")
w = run(h)
check("30-day look-back indexes all 30 records oldest first", ids(w) == spread, len(ids(w)))
bounds = [crit(c) for c in h.calls]
check("30-day look-back is read in five one-week slices", len(bounds) == 5, len(bounds))
check("slices are contiguous: each starts where the previous ended (the end is exclusive)",
      all(bounds[i][1] == bounds[i + 1][0] for i in range(len(bounds) - 1))
      and bounds[0][0] == T0 - 30 * DAY and bounds[-1][1] == T0 + DAY, bounds)
check("after the look-back the state keeps only the reconcile window",
      len(state_of(h)["keys"]) == 1 and state_of(h)["init_done"] is True, len(state_of(h)["keys"]))
clock.advance(5 * MIN)
h.calls.clear()
check("the run after a long look-back reads one day back in one request, indexes nothing",
      len(run(h).events) == 0 and len(h.calls) == 1 and crit(h.calls[0])[0] == T0 - DAY)
check("look-back above 100 days is possible for the portal audit log",
      (lambda hh: (run(hh), crit(hh.calls[0])[0] == clock.ms - 200 * DAY)[1])(Helper(Portal(), initial_lookback_minutes="288000")))
reset_clock()
h0 = Helper(Portal(), initial_lookback_minutes="0")
run(h0)
check("look-back 0 starts from now (one interval back)", crit(h0.calls[0])[0] == T0 - 300_000, crit(h0.calls[0]))

# --- P7. API failures ----------------------------------------------------------------------------------
reset_clock()
p = Portal()
spread = [p.add(T0 - d * DAY - HOUR)["_id"] for d in range(29, -1, -1)]
down = {"on": True}


def third_slice_down(body, idx):
    lo, hi = body["criteria"][0]["value"]
    if down["on"] and lo == T0 - 30 * DAY + 14 * DAY:
        return Response({}, 503, "upstream")
    return p.handle(body, clock.ms)


h = Helper(third_slice_down, initial_lookback_minutes="43200")
w = run(h)
check("persistent 5xx on slice 3: slices 1 and 2 indexed, slice 4 never requested",
      ids(w) == spread[:14] and len(h.calls) == 2 + (collector.MAX_RETRIES + 1), (len(ids(w)), len(h.calls)))
check("5xx retried with back-off 2, 4, 8 seconds", clock.sleeps == [2.0, 4.0, 8.0], clock.sleeps)
check("stopped run logged as an error with a resume hint",
      any("run stopped at slice 3" in m and "resumes" in m for m in h.errors), h.errors)
st = state_of(h)
check("state stops at the end of slice 2 and the look-back is marked unfinished",
      st["read_ms"] == T0 - 16 * DAY and st["init_done"] is False, st)
down["on"] = False
clock.advance(5 * MIN)
h.errors.clear()
h.warnings.clear()
w2 = run(h)
check("next run finishes the look-back: the other 16 records, none twice, none lost "
      "(the maximum catch-up of one day does not cut an unfinished look-back)",
      ids(w2) == spread[14:] and not h.warnings and not h.errors, (len(ids(w2)), h.warnings))

reset_clock()
p = Portal()
a = p.add(T0 - 2 * DAY - HOUR)
b = p.add(T0 - HOUR)
auth = {"ok": False}
h = Helper(lambda body, idx: p.handle(body, clock.ms) if auth["ok"] else Response({}, 401, '{"message":"Unauthorized"}'),
           initial_lookback_minutes="4320")
w = run(h)
check("HTTP 401 stops the run after one request and names the Unified Account ID",
      len(w.events) == 0 and len(h.calls) == 1 and any("401" in m and "Unified Account ID" in m for m in h.errors), h.errors)
check("a failed first run keeps the start of the look-back", state_of(h)["read_ms"] == T0 - 3 * DAY
      and state_of(h).get("init_done") is False, state_of(h))
clock.advance(2 * HOUR)
auth["ok"] = True
check("once the key works the whole look-back is collected from its original start",
      ids(run(h)) == [a["_id"], b["_id"]])
reset_clock()
for status, text, needle in ((403, '{"message":"Api Key is disabled"}', "Api Key is disabled"),
                             (400, '{"error":"bad criteria"}', "bad criteria"), (404, "", "endpoint not found")):
    hh = Helper(lambda body, idx, s=status, t=text: Response({}, s, t))
    ww = run(hh)
    check(f"HTTP {status}: one request, no retry, body in the error",
          len(hh.calls) == 1 and len(ww.events) == 0 and any(needle in m for m in hh.errors), hh.errors)
clock.sleeps.clear()
p = Portal()
p.add(T0 - HOUR)
h = Helper(lambda body, idx: Response({}, 429, "", {"Retry-After": "7"}) if idx == 0 else p.handle(body, clock.ms))
check("HTTP 429 honours Retry-After and continues", len(run(h).events) == 1 and clock.sleeps == [7], clock.sleeps)
clock.sleeps.clear()
h = Helper(lambda body, idx: Response({}, 400, '{"errorCode":"E0000047","errorSummary":"API call exceeded rate limit '
                                                'due to too many requests."}') if idx < 2 else p.handle(body, clock.ms))
check("rate limit sent as HTTP 400 E0000047 is waited out and retried, not treated as a bad request",
      len(run(h).events) == 1 and clock.sleeps == [60, 60] and not h.errors, (clock.sleeps, h.errors))
clock.sleeps.clear()


def boom(body, idx):
    raise ConnectionError("dns failure")


h = Helper(boom)
w = run(h)
check("connection errors are retried, then the run stops with 'max retries'",
      len(h.calls) == collector.MAX_RETRIES + 1 and any("max retries" in m for m in h.errors) and not w.events)
h = Helper(lambda body, idx: Response({"documents": [{"_id": "b" * 24, "modifiedTimestamp": iso(T0 - HOUR)}],
                                       "pageDescriptor": {"total": 9, "hasNext": True}}))
w = run(h)
check("an API that returns the same page again does not loop forever",
      len(h.calls) == 2 and any("same page again" in m for m in h.errors), (len(h.calls), h.errors))
h = Helper(lambda body, idx: Response({"documents": [{"_id": "c" * 24, "modifiedTimestamp": iso(T0 - HOUR)}],
                                       "pageDescriptor": {"total": 3, "hasNext": False}}))
w = run(h)
check("fewer records than the API announces, every time: the period is read three times, what came is "
      "indexed once and a warning is logged",
      len(w.events) == 1 and len(h.calls) == 3 and any("announced 3" in m and "3 reads" in m for m in h.warnings),
      (len(h.calls), h.warnings))
clock.sleeps.clear()
h = Helper(lambda body, idx: Response({"documents": [{"_id": "d" * 24, "modifiedTimestamp": iso(T0 - HOUR)}] * 3,
                                       "pageDescriptor": {"total": 1, "hasNext": False}}))
check("a record repeated inside one answer is indexed once", len(run(h).events) == 1 and not h.warnings, h.warnings)
for name, answer in (("without pageDescriptor", {"documents": [{"_id": "e" * 24, "modifiedTimestamp": iso(T0 - HOUR)}]}),
                     ("without documents", {"pageDescriptor": {"total": 0, "hasNext": False}}),
                     ("that is an empty object", {}),
                     ("that is not an object", []),
                     ("whose documents is not a list", {"documents": None, "pageDescriptor": {"total": 0}})):
    h = Helper(lambda body, idx, answer=answer: Response(answer))
    w = run(h)
    check(f"an HTTP 200 answer {name} is not taken for 'no records': error, no event, the period stays unread",
          not w.events and any("unexpected answer" in m for m in h.errors)
          and state_of(h)["read_ms"] == T0 - DAY and state_of(h)["init_done"] is False, (h.errors, state_of(h)))
h = Helper(lambda body, idx: Response({"documents": [], "pageDescriptor": {"total": 0, "pageSize": 0,
                                                                         "hasNext": False, "hasPrev": False}}))
w = run(h)
check("the API's real answer for an empty period is accepted: no event, no error, read to the end",
      not w.events and not h.errors and not h.warnings and state_of(h)["read_ms"] == T0 and state_of(h)["init_done"])

# --- P8. outage and quiet periods ------------------------------------------------------------------------
reset_clock()
p = Portal()
h = Helper(p)
run(h)
for n in range(1, 13):                      # two quiet days, a run every four hours
    clock.advance(4 * HOUR)
    run(h)
check("a quiet account produces no warning and no error (twelve runs over two days)",
      not h.warnings and not h.errors, h.warnings)
during = p.add(clock.ms + 1 * DAY)
last_day = p.add(clock.ms + 2 * DAY + 12 * HOUR)
clock.advance(3 * DAY)                      # the collector was down for three days
h.calls.clear()
w = run(h)
check("three-day outage with the default maximum catch-up of one day: warning, only the last day read",
      ids(w) == [last_day["_id"]] and any("maximum catch-up" in m for m in h.warnings)
      and crit(h.calls[0])[0] == clock.ms - DAY, (ids(w), h.warnings))
reset_clock()
p = Portal()
h = Helper(p, max_backfill_minutes="10080")
run(h)
during = p.add(clock.ms + 1 * DAY)
last_day = p.add(clock.ms + 2 * DAY + 12 * HOUR)
clock.advance(3 * DAY)
w = run(h)
check("the same outage with a maximum catch-up of seven days: everything collected, no warning",
      ids(w) == [during["_id"], last_day["_id"]] and not h.warnings, (ids(w), h.warnings))
reset_clock()
p = Portal()
h = Helper(p, max_backfill_minutes="0")
run(h)
got = []
for n in range(6):
    p.add(clock.ms + 2 * MIN)
    clock.advance(5 * MIN)
    got += ids(run(h))
check("maximum catch-up 0 does not blind the input: records between normal runs are still indexed",
      len(got) == 6 and len(set(got)) == 6 and not h.warnings, (len(got), h.warnings))

# --- P9. clock differences and odd records ----------------------------------------------------------------
reset_clock()
p = Portal()
ahead = p.add(T0 + 2 * HOUR, visible_ms=T0)
h = Helper(p)
check("a record two hours ahead of the collector's clock is indexed", ids(run(h)) == [ahead["_id"]])
clock.advance(5 * MIN)
check("and not again", ids(run(h)) == [])
h = Helper(lambda body, idx: Response({"documents": [
    {"_id": "e" * 24, "timestamp": T0 - 2 * HOUR, "action": "LOGIN"},
    {"_id": "f" * 24, "action": "LOGOUT"},
    {"modifiedTimestamp": iso(T0 - HOUR), "action": "CREATE"},
    "not a record"], "pageDescriptor": {"total": 3, "hasNext": False}}))
w = run(h)
check("records without modifiedTimestamp, without any time, or without an id are still indexed",
      len(w.events) == 3 and sorted(e["time"] for e in w.events) == [(T0 - 2 * HOUR) / 1000.0, (T0 - HOUR) / 1000.0, clock.ms / 1000.0],
      [e["time"] for e in w.events])
clock.advance(5 * MIN)
check("and they are not indexed again on the next run", len(run(h).events) == 0)
for text, want in (("2026-12-21T15:43:57.938Z", 1797867837938), ("2026-12-21T15:43:57Z", 1797867837000),
                   ("2026-12-21T17:43:57.938+02:00", 1797867837938), ("2026-12-21T15:43:57.938123Z", 1797867837938),
                   ("2026-12-21 15:43:57.9", 1797867837900), (1797867837938, 1797867837938), ("1797867837938", 1797867837938),
                   ("yesterday", None), ("", None), (None, None), (True, None)):
    check(f"time value {text!r} read as {want}", collector._iso_ms(text) == want, collector._iso_ms(text))

# --- P10. checkpoint store (KV store) failures -------------------------------------------------------------
reset_clock()
p = Portal()
recs = [p.add(T0 - n * HOUR)["_id"] for n in (3, 2, 1)]
h = Helper(p)
h.kv_read_ok = lambda key: False
w = run(h)
check("checkpoint store unreadable: no request, no event, an error that says so",
      len(h.calls) == 0 and len(w.events) == 0 and any("checkpoint store" in m for m in h.errors), h.errors)
check("checkpoint store unreadable: no state is written over what is stored", "test:portal:state" not in h.checkpoints)
h.kv_read_ok = lambda key: True
clock.advance(5 * MIN)
check("when the store is back the run is a normal first run", sorted(ids(run(h))) == sorted(recs))
h.kv_read_ok = lambda key: False
clock.advance(5 * MIN)
p.add(clock.ms - MIN)
check("store unreadable on a later run: nothing indexed twice, nothing started over", len(run(h).events) == 0)
h.kv_read_ok = lambda key: True
clock.advance(5 * MIN)
check("store back: only the record that was waiting is indexed", len(run(h).events) == 1)

reset_clock()
h = Helper(p)
h.kv_write_ok = lambda key: False
w = run(h)
check("checkpoint store not writable: stopped before any request and any event",
      len(h.calls) == 0 and len(w.events) == 0 and any("checkpoint store" in m for m in h.errors))
check("a failed write is tried three times", clock.sleeps == [2.0, 4.0], clock.sleeps)
clock.sleeps.clear()
h = Helper(p, checkpoints={"test:portal:state": "{not json"})
w = run(h)
check("unreadable stored state: the run stops instead of starting over (no event, state untouched)",
      len(w.events) == 0 and h.checkpoints["test:portal:state"] == "{not json"
      and any("unreadable" in m for m in h.errors), h.errors)

reset_clock()
p = Portal()
many = [p.add(T0 - 10 * HOUR + n * 1000)["_id"] for n in range(450)]
h = Helper(p)
writes = {"n": 0}


def fail_third_state_write(key):
    if key.endswith(":portal:state"):
        writes["n"] += 1
        return writes["n"] not in (3, 4, 5)       # the save after the first 200 events fails three times
    return True


h.kv_write_ok = fail_third_state_write
w = run(h)
check("store fails in the middle of a run: the run stops with an error",
      any("checkpoint store" in m for m in h.errors) and len(w.events) == 400, (len(w.events), h.errors))
h.kv_write_ok = lambda key: True
clock.advance(5 * MIN)
w2 = run(h)
allids = ids(w) + ids(w2)
check("after a store failure in mid-run nothing is lost and at most one batch of 200 is indexed twice",
      set(allids) == set(many) and len(allids) - len(set(allids)) <= collector.SAVE_EVERY_EVENTS,
      (len(set(allids)), len(allids)))

reset_clock()
p = Portal()
many = [p.add(T0 - 10 * HOUR + n * 1000)["_id"] for n in range(450)]
h = Helper(p)
w = EventWriter(fail_at=310)
try:
    collector.collect_events(h, w)
    crashed = False
except BrokenPipeError:
    crashed = True
clock.advance(5 * MIN)
w2 = run(h)
allids = ids(w) + ids(w2)
check("input stopped by Splunk in the middle of writing: next run loses nothing, repeats less than one batch",
      crashed and set(allids) == set(many) and len(allids) - len(set(allids)) < collector.SAVE_EVERY_EVENTS,
      (crashed, len(set(allids)), len(allids)))

# --- P11. state size ---------------------------------------------------------------------------------------
reset_clock()
p = Portal()
h = Helper(p)
run(h)
total = 0
for n in range(72):                          # three days, a run every hour, ten records an hour
    for k in range(10):
        p.add(clock.ms + k * MIN)
    clock.advance(HOUR)
    total += len(run(h).events)
st = state_of(h)
check("three days of steady traffic: every record indexed once", total == 720, total)
check("the state holds only the reconcile window (about one day of records), not everything",
      230 <= len(st["keys"]) <= 250, len(st["keys"]))
saved = collector.MAX_PORTAL_KEYS
collector.MAX_PORTAL_KEYS = 100
clock.advance(HOUR)
run(h)
st = state_of(h)
check("more records in the window than the state can hold: the newest are remembered, the window is "
      "shortened to them, and a warning says so",
      len(st["keys"]) == 100 and st["read_ms"] - DAY < st["floor_ms"] <= min(st["keys"].values())
      and any("reads again only from" in m for m in h.warnings), (len(st["keys"]), h.warnings))
again = 0
for n in range(6):
    clock.advance(5 * MIN)
    again += len(run(h).events)
check("a full state does not index anything twice on the following runs", again == 0, again)
fresh = [p.add(clock.ms + k)["_id"] for k in range(30)]
clock.advance(5 * MIN)
got = ids(run(h))
clock.advance(5 * MIN)
got += ids(run(h))
check("and new records are still indexed once", sorted(got) == sorted(fresh), len(got))
collector.MAX_PORTAL_KEYS = saved

# --- P12. inputs side by side, switching an existing input -------------------------------------------------
reset_clock()
p = Portal()
x = p.add(T0 - HOUR)
store = {}
h1 = Helper(p, checkpoints=store, stanza="prod")
h2 = Helper(p, checkpoints=store, stanza="cwaap_audit://lab")
w1, w2 = run(h1), run(h2)
check("two inputs keep separate state (both index the record once)",
      ids(w1) == ids(w2) == [x["_id"]] and "prod:portal:state" in store and "lab:portal:state" in store, list(store))
old_cp = json.dumps({"ts": T0 - 10 * MIN, "ids": ["t1"]})
h = Helper(p, checkpoints={"test:audit:last_ts": old_cp, "test:audit:read_ts": json.dumps({"ts": T0 - 5 * MIN})},
           account_id=APID)
w = run(h)
check("an input from 1.0.0 that gets a Unified Account ID reads the portal audit log only",
      set(h.urls()) == {PORTAL_URL} and ids(w) == [x["_id"]], h.urls())
check("its 1.0.0 checkpoint is left as it was", h.checkpoints["test:audit:last_ts"] == old_cp)
check("the switch is announced in the log", any("collected the Application Protection activity log before" in m for m in h.infos))
h = Helper(p, unified_account_id="not-an-id")
run(h)
check("a Unified Account ID that is not 24 hexadecimal characters produces a warning (still attempted)",
      any("not 24 hexadecimal" in m for m in h.warnings) and len(h.calls) == 1)
h = Helper(p, api_key=None)
w = run(h)
check("missing API key: no request, error logged", len(h.calls) == 0 and h.errors and not w.events)

# --- P13. long simulated operation with random late arrivals and API failures ------------------------------
for seed in (1, 2, 3):
    rnd = random.Random(seed)
    reset_clock()
    p = Portal()
    for n in range(40):
        p.add(T0 - rnd.randrange(1, 20 * HOUR))
    flaky = {"on": False}

    def sometimes_down(body, idx):
        if flaky["on"]:
            return Response({}, 503, "upstream")
        return p.handle(body, clock.ms)

    h = Helper(sometimes_down, portal_page_size=str(rnd.choice((3, 7, 50, 500))))
    seen = []
    for step in range(600):                  # 600 runs, five minutes apart (about two days)
        for k in range(rnd.randrange(0, 4)):
            when = clock.ms + rnd.randrange(0, 5 * MIN)
            delay = rnd.choice((0, 0, 0, 30_000, 10 * MIN, 3 * HOUR, 20 * HOUR))
            p.add(when - delay, visible_ms=when)
        clock.advance(5 * MIN)
        flaky["on"] = rnd.random() < 0.15
        seen += ids(run(h))
    flaky["on"] = False
    clock.advance(5 * MIN)
    seen += ids(run(h))
    want = {d["doc"]["_id"] for d in p.docs if d["mod"] >= T0 - DAY}
    check(f"simulation {seed}: 600 runs, records up to 20 hours late, API down 15% of the runs - "
          f"every record indexed exactly once ({len(want)} records)",
          set(seen) == want and len(seen) == len(set(seen)), (len(want), len(seen), len(set(seen))))

rnd = random.Random(7)
reset_clock()
p = Portal()
h = Helper(p)
bad = {"on": False}
h.kv_write_ok = lambda key: not (bad["on"] and rnd.random() < 0.5)
h.kv_read_ok = lambda key: not (bad["on"] and rnd.random() < 0.3)
seen = []
unexplained = 0
store_failed_before = False
for step in range(600):
    for k in range(rnd.randrange(0, 4)):
        when = clock.ms + rnd.randrange(0, 5 * MIN)
        p.add(when - rnd.choice((0, 0, 10 * MIN, 3 * HOUR)), visible_ms=when)
    clock.advance(5 * MIN)
    bad["on"] = rnd.random() < 0.2
    new = ids(run(h))
    if not store_failed_before:
        unexplained += len([i for i in new if i in seen])
    store_failed_before = bad["on"]
    seen += new
bad["on"] = False
clock.advance(5 * MIN)
seen += ids(run(h))
check("in that simulation a record is indexed twice only in the run after a store failure", unexplained == 0, unexplained)
want = {d["doc"]["_id"] for d in p.docs if d["mod"] >= T0 - DAY}
check(f"simulation with the checkpoint store failing in 20% of the runs: no record lost ({len(want)} records, "
      f"{len(seen) - len(set(seen))} indexed twice)", set(seen) == want, (len(want), len(set(seen))))

# --- P14. answers that are short or wrong inside a long look-back; odd records; a small state -----------------
reset_clock()
p = Portal()
month = [p.add(T0 - d * DAY - HOUR)["_id"] for d in range(29, -1, -1)]
h = Helper(lambda body, idx: Response({"documents": []}) if idx == 0 else p.handle(body, clock.ms),
           initial_lookback_minutes="43200")
w1 = run(h)
clock.advance(5 * MIN)
w2 = run(h)
check("30-day look-back, first period answered once with a bare empty list: the run stops, the next run "
      "reads the period again, all 30 records are indexed once",
      not w1.events and any("unexpected answer" in m for m in h.errors) and ids(w2) == month, (len(w1.events), len(w2.events)))

reset_clock()
p = Portal()
for d in range(29, -1, -1):
    for k in range(4):
        p.add(T0 - d * DAY - HOUR - k * MIN)
everything = {d["doc"]["_id"] for d in p.docs}


def short_once(body, idx):
    r = p.handle(body, clock.ms)
    if idx == 0:                            # 5 records of the period, the total says more, "no next page"
        r._data = {"documents": r._data["documents"][:5],
                   "pageDescriptor": dict(r._data["pageDescriptor"], hasNext=False)}
    return r


h = Helper(short_once, initial_lookback_minutes="43200")
w = run(h)
check("30-day look-back, first period answered once with fewer records than announced: the period is read "
      "again in the same run and nothing is missing",
      set(ids(w)) == everything and len(ids(w)) == len(everything) and not h.warnings
      and any("reading the period again" in m for m in h.infos), (len(ids(w)), len(everything), h.warnings))
clock.sleeps.clear()

reset_clock()
p = Portal()
p.add(T0 - HOUR)
stray = {"_id": "5" * 24, "modifiedTimestamp": iso(T0 - 10 * DAY), "timestamp": T0 - 10 * DAY, "action": "LOGIN"}


def with_stray(body, idx):                  # an API that returns a record from outside the period asked for
    r = p.handle(body, clock.ms)
    r._data["documents"].append(dict(stray))
    r._data["pageDescriptor"]["total"] += 1
    return r


h = Helper(with_stray)
got = []
for n in range(6):
    got += ids(run(h))
    clock.advance(5 * MIN)
check("a record the API returns on every run from outside the period asked for is indexed once, not every run",
      got.count("5" * 24) == 1 and len(got) == 2, got)

for label, bad_time in (("infinity", float("inf")), ("not a number", float("nan")), ("a number far too large", 1e30),
                        ("a negative number", -5), ("text", "soon"), ("missing", None)):
    reset_clock()
    odd = {"_id": "6" * 24, "modifiedTimestamp": bad_time, "timestamp": T0 - 2 * HOUR, "action": "LOGIN"}
    if bad_time is None:
        del odd["modifiedTimestamp"]
    h = Helper(lambda body, idx, odd=odd: Response({"documents": [dict(odd)],
                                                    "pageDescriptor": {"total": 1, "hasNext": False}}))
    w = run(h)
    clock.advance(5 * MIN)
    w2 = run(h)
    check(f"record whose modifiedTimestamp is {label}: no crash, indexed once, with the time of 'timestamp'",
          len(w.events) == 1 and not w2.events and not h.errors and w.events[0]["time"] == (T0 - 2 * HOUR) / 1000.0,
          (len(w.events), len(w2.events), h.errors))
check("_sane_ms refuses infinity, NaN, negative and absurd numbers",
      all(collector._iso_ms(v) is None for v in (float("inf"), float("-inf"), float("nan"), -1, 1e30, "-7", "1" * 40))
      and collector._iso_ms(T0) == T0 and collector._iso_ms(str(T0)) == T0)

saved_keys, saved_every = collector.MAX_PORTAL_KEYS, collector.SAVE_EVERY_EVENTS
collector.MAX_PORTAL_KEYS, collector.SAVE_EVERY_EVENTS = 5, 1
reset_clock()
p = Portal()
same_ms = T0 - 2 * HOUR
known = [p.add(same_ms, _id=f"b{n:023x}")["_id"] for n in range(5)]
h = Helper(p)
got = ids(run(h))
late = [p.add(same_ms, visible_ms=T0 + MIN, _id=f"a{n:023x}")["_id"] for n in range(3)]   # same millisecond, shown later
clock.advance(5 * MIN)
got += ids(run(h))
clock.advance(5 * MIN)
got += ids(run(h))
check("full state and late records in the same millisecond as remembered ones: the remembered ones are not "
      "indexed again, the late ones are indexed once", sorted(got) == sorted(known + late), got)
collector.MAX_PORTAL_KEYS, collector.SAVE_EVERY_EVENTS = 60, 7
for seed in (11, 12, 13):
    rnd = random.Random(seed)
    reset_clock()
    p = Portal()
    flaky = {"on": False}

    def sometimes_down(body, idx):
        if flaky["on"] and rnd.random() < 0.5:
            return Response({}, 503, "upstream")
        return p.handle(body, clock.ms)

    h = Helper(sometimes_down, portal_page_size=str(rnd.choice((5, 40, 500))))
    seen = []
    for step in range(300):                  # far more records in a day than the state may hold
        for k in range(rnd.choice((0, 0, 1, 3, 25, 90))):
            p.add(clock.ms + rnd.randrange(0, 5 * MIN))
        clock.advance(5 * MIN)
        flaky["on"] = rnd.random() < 0.15
        seen += ids(run(h))
    flaky["on"] = False
    clock.advance(5 * MIN)
    seen += ids(run(h))
    want = {d["doc"]["_id"] for d in p.docs}
    check(f"simulation {seed}: a state of 60 records, bursts of up to 90 records in five minutes, saves every "
          f"7 events, API down in 15% of the runs - every record indexed exactly once ({len(want)} records)",
          set(seen) == want and len(seen) == len(set(seen)) and len(state_of(h)["keys"]) <= 60 + 90,
          (len(want), len(seen), len(set(seen)), len(state_of(h)["keys"])))
collector.MAX_PORTAL_KEYS, collector.SAVE_EVERY_EVENTS = saved_keys, saved_every
clock.sleeps.clear()

# --- A. Application Protection activity log path (no Unified Account ID) ------------------------------------
clock.sleeps.clear()


def act_rec(ts, tid):
    return {"startDate": ts, "trackingId": tid, "userEmail": "admin@example.com",
            "processTypeText": "Application settings changed", "status": "SUCCESS",
            "userIp": "203.0.113.10", "activityType": {"Value": "Policy updated"}}


class ActivityAPI:
    def __init__(self):
        self.rows = []

    def __call__(self, body, idx):
        c = body["criteria"][0]
        rows = sorted((r for r in self.rows if c["lower"] <= r["startDate"] <= c["upper"]), key=lambda r: r["startDate"])
        size = body["pagination"]["size"]
        page = body["pagination"]["page"]
        return Response({"userActivityLogs": rows[page * size:(page + 1) * size]})


def act_ids(writer):
    return [json.loads(e["data"])["trackingId"] for e in writer.events]


def lower(call):
    return call[1]["criteria"][0]["lower"]


reset_clock()
api = ActivityAPI()
api.rows.append(act_rec(T0 - HOUR, "t1"))
h = Helper(activity=api, unified_account_id=None, account_id=APID)
w = run(h)
check("without a Unified Account ID the input reads the activity log only, as 1.0.0",
      set(h.urls()) == {ACTIVITY_URL} and act_ids(w) == ["t1"]
      and all(e["source"] == "radware:cwaap:audit" for e in w.events) and h.calls[0][2]["Context"] == APID, h.urls())
check("the 1.0.0 checkpoint key and format are unchanged",
      json.loads(h.checkpoints["test:audit:last_ts"]) == {"ts": T0 - HOUR, "ids": ["t1"]}, h.checkpoints.get("test:audit:last_ts"))
check("a complete run records how far it read", json.loads(h.checkpoints["test:audit:read_ts"]) == {"ts": T0})
check("no portal state is created by an activity-log input", "test:portal:state" not in h.checkpoints)
for n in range(1, 10):                       # three quiet days, a run every eight hours
    clock.advance(8 * HOUR)
    h.calls.clear()
    w = run(h)
check("quiet account for three days: no 'gap' warning (1.0.0 warned here on every run)",
      not h.warnings and not w.events and any("no audit record newer than" in m for m in h.infos), h.warnings)
check("after a quiet period a run reads the same period as 1.0.0: the last day, one request",
      len(h.calls) == 1 and lower(h.calls[0]) == clock.ms - DAY, (len(h.calls), lower(h.calls[0]) - clock.ms))
api.rows.append(act_rec(clock.ms + HOUR, "t2"))
clock.advance(8 * HOUR)
check("the next record after the quiet period is indexed once", act_ids(run(h)) == ["t2"])
clock.advance(5 * MIN)
check("and not twice", act_ids(run(h)) == [])
api.rows.append(act_rec(clock.ms + DAY, "t3"))
api.rows.append(act_rec(clock.ms + 3 * DAY - HOUR, "t4"))
clock.advance(3 * DAY)
w = run(h)
check("a real three-day outage still warns and applies the maximum catch-up",
      act_ids(w) == ["t4"] and any("exceeds the maximum catch-up" in m for m in h.warnings), (act_ids(w), h.warnings))



class LateActivityAPI(ActivityAPI):
    """Activity log where a record can become visible after its startDate, on the API's own clock."""

    def __init__(self, api_clock_behind_ms=0):
        super().__init__()
        self.visible_at = {}
        self.behind = api_clock_behind_ms
        self.empty = False

    def add(self, start_ms, tid, visible_ms=None):
        self.rows.append(act_rec(start_ms, tid))
        self.visible_at[tid] = start_ms if visible_ms is None else visible_ms

    def __call__(self, body, idx):
        if self.empty:
            return Response({"userActivityLogs": []})
        api_now = clock.ms - self.behind
        c = body["criteria"][0]
        rows = sorted((r for r in self.rows if c["lower"] <= r["startDate"] <= c["upper"]
                       and self.visible_at[r["trackingId"]] <= api_now), key=lambda r: r["startDate"])
        size, page = body["pagination"]["size"], body["pagination"]["page"]
        return Response({"userActivityLogs": rows[page * size:(page + 1) * size]})


reset_clock()
api = LateActivityAPI()
api.add(T0 - HOUR, "q1")
h = Helper(activity=api, unified_account_id=None, account_id=APID)
got = act_ids(run(h))
api.add(clock.ms + MIN, "q2", visible_ms=clock.ms + 22 * MIN)      # shown 21 minutes after its time
for n in range(8):
    clock.advance(5 * MIN)
    got += act_ids(run(h))
check("activity log, quiet account, a record the API shows 21 minutes after its time is indexed (as 1.0.0 did)",
      got == ["q1", "q2"], got)

reset_clock()
api = LateActivityAPI(api_clock_behind_ms=20 * MIN)                # the collector's clock is 20 minutes ahead
api.add(T0 - HOUR, "s0")
h = Helper(activity=api, unified_account_id=None, account_id=APID)
got = act_ids(run(h))
for n in range(12):
    api.add(clock.ms - 20 * MIN + n, f"s{n + 1}")                  # stamped with the API's time
    clock.advance(5 * MIN)
    got += act_ids(run(h))
clock.advance(30 * MIN)
got += act_ids(run(h))
check("activity log, collector clock 20 minutes ahead of the API: all 13 records indexed once (as 1.0.0 did)",
      got == [f"s{n}" for n in range(13)], got)

reset_clock()
api = LateActivityAPI()
api.add(T0 - HOUR, "e0")
h = Helper(activity=api, unified_account_id=None, account_id=APID)
got = act_ids(run(h))
api.empty = True                                                   # 20 minutes of empty HTTP 200 answers
api.add(clock.ms + 2 * MIN, "e1")
for n in range(4):
    clock.advance(5 * MIN)
    got += act_ids(run(h))
api.empty = False
clock.advance(5 * MIN)
got += act_ids(run(h))
check("activity log, the API answers 'no records' for 20 minutes: the record of that time is indexed afterwards",
      got == ["e0", "e1"], got)

reset_clock()
api = LateActivityAPI()
api.add(T0 - 7 * HOUR, "f0")
api.add(T0 - 3 * HOUR, "f1")
h = Helper(activity=api, unified_account_id=None, account_id=APID,
           checkpoints={"test:audit:last_ts": json.dumps({"ts": T0 - 7 * HOUR, "ids": ["f0"]}),
                        "test:audit:read_ts": json.dumps({"ts": T0 + 5 * DAY})})
check("activity log, a stored read position in the future does not move the start: the unindexed record "
      "after the checkpoint is collected", act_ids(run(h)) == ["f1"])

reset_clock()
api = ActivityAPI()
api.rows.append(act_rec(T0 - 2 * HOUR, "u1"))
cp10 = {"test:audit:last_ts": json.dumps({"ts": T0 - 2 * HOUR, "ids": ["u1"]})}
h = Helper(activity=api, unified_account_id=None, account_id=APID, checkpoints=dict(cp10))
w = run(h)
check("upgrade from 1.0.0 (no read position stored yet): starts at the checkpoint as 1.0.0 did, no duplicate",
      lower(h.calls[0]) == T0 - 2 * HOUR and not w.events, lower(h.calls[0]))
for bad_value in ("garbage", json.dumps({"ts": T0 + 10 * DAY}), json.dumps({"x": 1})):
    hh = Helper(activity=api, unified_account_id=None, account_id=APID,
                checkpoints=dict(cp10, **{"test:audit:read_ts": bad_value}))
    ww = run(hh)
    check(f"read position {bad_value!r}: the run starts at the checkpoint as 1.0.0 did, no duplicate",
          lower(hh.calls[0]) == T0 - 2 * HOUR and not ww.events and not hh.errors, lower(hh.calls[0]) - T0)
h = Helper(activity=lambda body, idx: Response({}, 503, "upstream"), unified_account_id=None, account_id=APID)
run(h)
check("a failed activity-log run does not record a read position", "test:audit:read_ts" not in h.checkpoints)
clock.sleeps.clear()
h = Helper(activity=api, unified_account_id=None, account_id=APID)
h.kv_read_ok = lambda key: False
w = run(h)
check("activity log, checkpoint store unreadable: no request and no event "
      "(1.0.0 took this for a first run and indexed the look-back again)",
      len(h.calls) == 0 and not w.events and any("checkpoint store" in m for m in h.errors), h.errors)
h = Helper(activity=api, unified_account_id=None, account_id=APID)
h.kv_write_ok = lambda key: False
w = run(h)
check("activity log, checkpoint store not writable: no request and no event", len(h.calls) == 0 and not w.events)
clock.sleeps.clear()
h = Helper(activity=lambda body, idx: Response({}, 400, '{"errorCode":"E0000047","errorSummary":"exceeded rate limit"}',
                                               {"Retry-After": "3"}) if idx == 0 else api(body, idx),
           unified_account_id=None, account_id=APID)
w = run(h)
check("activity log: rate limit sent as HTTP 400 E0000047 is retried (1.0.0 stopped the run)",
      act_ids(w) == ["u1"] and clock.sleeps == [3] and not h.errors, (clock.sleeps, h.errors))
h = Helper(activity=lambda body, idx: Response({}, 400, '{"error":"max days: 100"}'), unified_account_id=None, account_id=APID)
run(h)
check("activity log: any other HTTP 400 is still a permanent error, one request",
      len(h.calls) == 1 and any("max days: 100" in m for m in h.errors))
h = Helper(activity=lambda body, idx: Response({}, 401, ""), unified_account_id=None, account_id=APID)
run(h)
check("activity log: HTTP 401 still names the Application Protection ID",
      any("401" in m and "Application Protection ID" in m for m in h.errors))
h = Helper(activity=api, unified_account_id=None, account_id=None)
w = run(h)
check("no ID at all: no request, error logged", len(h.calls) == 0 and h.errors and not w.events)


# --- V. validate_input ----------------------------------------------------------------------------------------
def rejects(**params):
    try:
        collector.validate_input(None, Definition(**params))
        return None
    except ValueError as exc:
        return str(exc)


check("validate: Unified Account ID alone accepted", rejects(unified_account_id=UNIFIED, api_key="k") is None)
check("validate: Application Protection ID alone accepted (1.0.0 inputs)", rejects(account_id=APID, api_key="k") is None)
check("validate: both IDs accepted", rejects(unified_account_id=UNIFIED, account_id=APID, api_key="k") is None)
check("validate: no ID rejected, both IDs named in the message",
      "Unified Account ID" in (rejects(api_key="k") or "") and "Application Protection ID" in (rejects(api_key="k") or ""))
check("validate: a UUID entered as Unified Account ID rejected with the reason",
      "Application Protection ID" in (rejects(unified_account_id=APID, api_key="k") or ""))
check("validate: missing API key rejected", "API Key" in (rejects(unified_account_id=UNIFIED, api_key="") or ""))
check("validate: look-back above 100 days accepted for the portal audit log",
      rejects(unified_account_id=UNIFIED, api_key="k", initial_lookback_minutes="288000") is None)
check("validate: look-back above 100 days still rejected for the activity log",
      "144000" in (rejects(account_id=APID, api_key="k", initial_lookback_minutes="144001") or ""))
check("validate: look-back above two years rejected",
      "two years" in (rejects(unified_account_id=UNIFIED, api_key="k", initial_lookback_minutes="1051201") or ""))
check("validate: non-numeric look-back rejected",
      "whole number" in (rejects(unified_account_id=UNIFIED, api_key="k", initial_lookback_minutes="1d") or ""))
check("validate: negative catch-up rejected", rejects(unified_account_id=UNIFIED, api_key="k", max_backfill_minutes="-5") is not None)

print()
print(f"{sum(results)}/{len(results)} checks passed")
raise SystemExit(0 if all(results) else 1)
