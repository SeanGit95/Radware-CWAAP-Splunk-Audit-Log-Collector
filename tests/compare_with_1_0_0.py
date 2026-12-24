#!/usr/bin/env python3
"""Runs the 1.0.0 collector and this collector side by side on the activity-log path.

An input without a Unified Account ID must behave as 1.0.0 did. This script drives both
modules through the same random history (records that become visible late, records with
the same time, quiet periods, outages of the collector, a skewed clock, API failures,
several settings) and compares, run by run:

  * the events written (content, time, source, sourcetype, index),
  * the requests sent to the API,
  * the number of errors logged.

Warnings may differ in one way only: 1.0.0 logs "gap since checkpoint" after every quiet
period, this version logs it only after a real gap.

Not compared, because 1.1.0 changed them on purpose: a failing checkpoint store, and the
rate limit sent as HTTP 400.

Usage:
    git show v1.0.0:package/bin/input_module_cwaap_audit.py > /tmp/old/input_module_cwaap_audit.py
    python tests/compare_with_1_0_0.py /tmp/old/input_module_cwaap_audit.py [number of histories]
"""
import importlib.util
import json
import os
import random
import sys
from pathlib import Path

if len(sys.argv) < 2:
    sys.exit(__doc__)
OLD_PATH = Path(sys.argv[1])
HISTORIES = int(sys.argv[2]) if len(sys.argv) > 2 else 40
NEW_PATH = Path(os.environ.get("COLLECTOR_MODULE_PATH") or (
    Path(__file__).resolve().parent.parent / "package" / "bin" / "input_module_cwaap_audit.py"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


old, new = load("collector_old", OLD_PATH), load("collector_new", NEW_PATH)
assert "1.0.0" in old.USER_AGENT, f"{OLD_PATH} is not the 1.0.0 collector ({old.USER_AGENT})"

MIN, HOUR, DAY = 60_000, 3_600_000, 86_400_000
T0 = 1_797_000_000_000
APID = "12345678-abcd-4def-8123-456789abcdef"


class Clock:
    def __init__(self):
        self.ms = T0

    def time(self):
        return self.ms / 1000.0

    def sleep(self, seconds):
        pass


clock = Clock()
old.time = clock
new.time = clock


class Response:
    def __init__(self, data=None, status=200, text="", headers=None):
        self._data, self.status_code, self.text, self.headers = data if data is not None else {}, status, text, headers or {}

    def json(self):
        return self._data


class API:
    """Activity-log endpoint: inclusive time range, sorted by startDate, pages by number."""

    def __init__(self, behind_ms):
        self.rows = []                     # (record, visible at, on the API's clock)
        self.behind = behind_ms
        self.mode = "ok"

    def add(self, start_ms, tid, visible_ms):
        self.rows.append(({"startDate": start_ms, "trackingId": tid, "userEmail": "admin@example.com",
                           "processTypeText": f"change {tid}", "status": "SUCCESS",
                           "activityType": {"Value": "Policy updated"}}, visible_ms))

    def answer(self, body, idx):
        if self.mode == "down":
            return Response({}, 503, "upstream")
        if self.mode == "denied":
            return Response({}, 401, "")
        if self.mode == "limit" and idx == 0:
            return Response({}, 429, "slow down", {"Retry-After": "5"})
        if self.mode == "broken":
            raise ConnectionError("connection reset")
        if self.mode == "empty":
            return Response({"userActivityLogs": []})
        api_now = clock.ms - self.behind
        c = body["criteria"][0]
        rows = sorted((r for r, vis in self.rows if c["lower"] <= r["startDate"] <= c["upper"] and vis <= api_now),
                      key=lambda r: r["startDate"])
        size, page = body["pagination"]["size"], body["pagination"]["page"]
        return Response({"userActivityLogs": rows[page * size:(page + 1) * size]})


class Helper:
    def __init__(self, api, **args):
        self.api = api
        self.args = dict({"account_id": APID, "api_key": "secret"}, **args)
        self.checkpoints = {}
        self.calls, self.infos, self.warnings, self.errors = [], [], [], []

    def get_log_level(self): return "INFO"
    def set_log_level(self, _): pass
    def get_input_stanza_names(self): return ["test"]
    def get_arg(self, name): return self.args.get(name)
    def get_interval(self): return 300
    def get_output_index(self): return "cwaap"
    def new_event(self, **kwargs): return kwargs
    def log_debug(self, _): pass
    def log_info(self, msg): self.infos.append(msg)
    def log_warning(self, msg): self.warnings.append(msg)
    def log_error(self, msg): self.errors.append(msg)
    def get_check_point(self, name): return self.checkpoints.get(name)
    def save_check_point(self, name, value): self.checkpoints[name] = value

    def send_http_request(self, url, method, payload, headers=None, **_):
        body = json.loads(payload)
        idx = len(self.calls)
        self.calls.append(body)
        return self.api.answer(body, idx)


class Writer:
    def __init__(self):
        self.events = []

    def write_event(self, event):
        self.events.append(event)


def one_run(module, helper):
    helper.calls, helper.warnings, helper.errors = [], [], []
    w = Writer()
    module.collect_events(helper, w)
    return w.events, helper.calls, helper.warnings, helper.errors


def gap(msgs):
    return [m for m in msgs if "gap since checkpoint" in m]


def rest(msgs):
    return [m for m in msgs if "gap since checkpoint" not in m]


problems = 0
total_runs = total_events = quiet_warnings_gone = gap_warnings_kept = 0
for seed in range(1, HISTORIES + 1):
    rnd = random.Random(seed)
    clock.ms = T0
    api = API(behind_ms=rnd.choice((0, 0, 10 * MIN, -10 * MIN, 25 * MIN)))
    args = {}
    for name, values in (("page_size", (None, "3", "50")), ("max_backfill_minutes", (None, "60", "1440", "4320")),
                         ("initial_lookback_minutes", (None, "0", "1440", "10080")),
                         ("backfill_chunk_minutes", (None, "120"))):
        v = rnd.choice(values)
        if v is not None:
            args[name] = v
    for n in range(rnd.randrange(0, 30)):                      # history before the first run
        when = T0 - rnd.randrange(0, 9 * DAY)
        api.add(when, f"h{seed}-{n}", when)
    h_old, h_new = Helper(api, **args), Helper(api, **args)
    busy = rnd.choice((0.2, 1.0, 3.0))
    serial = 0
    for step in range(400):
        api_now = clock.ms - api.behind
        last = None
        for k in range(int(rnd.random() * busy * 2)):
            serial += 1
            when = last if (last is not None and rnd.random() < 0.3) else api_now - rnd.randrange(0, 10 * MIN)
            last = when
            api.add(when, f"r{seed}-{serial}", when + rnd.choice((0, 0, 0, 30_000, 10 * MIN, 40 * MIN, 3 * HOUR)))
        api.mode = rnd.choices(("ok", "down", "empty", "limit", "denied", "broken"), (80, 8, 4, 4, 2, 2))[0]
        e_old, c_old, w_old, x_old = one_run(old, h_old)
        e_new, c_new, w_new, x_new = one_run(new, h_new)
        total_runs += 1
        total_events += len(e_new)
        quiet_warnings_gone += len(gap(w_old)) - len(gap(w_new))
        gap_warnings_kept += len(gap(w_new))
        why = None
        if e_old != e_new:
            why = f"events differ: 1.0.0 wrote {len(e_old)}, this version {len(e_new)}"
        elif c_old != c_new:
            why = f"requests differ: 1.0.0 sent {len(c_old)}, this version {len(c_new)}"
        elif len(x_old) != len(x_new):
            why = f"errors differ: {x_old} / {x_new}"
        elif rest(w_old) != rest(w_new) or len(gap(w_new)) > len(gap(w_old)):
            why = f"warnings differ: {w_old} / {w_new}"
        elif h_old.checkpoints.get("test:audit:last_ts") != h_new.checkpoints.get("test:audit:last_ts"):
            why = "checkpoints differ"
        if why:
            problems += 1
            print(f"DIFFERENT  history {seed}, run {step}, settings {args}, API {api.mode}: {why}")
            break
        clock.ms += rnd.choices((5 * MIN, 2 * HOUR, 30 * HOUR, 3 * DAY), (90, 6, 3, 1))[0]

print(f"\n{HISTORIES} histories, {total_runs} runs, {total_events} events: "
      f"{'identical to 1.0.0 in every run' if not problems else str(problems) + ' histories differ'}; "
      f"{quiet_warnings_gone} 'gap' warnings of 1.0.0 after a quiet period are not logged by this version, "
      f"{gap_warnings_kept} after a real gap still are")
sys.exit(1 if problems else 0)
