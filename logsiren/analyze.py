"""Puts requests together per IP address and finds patterns over time."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from . import rules

# attacks where a 2xx answer is worth a look: the request may have worked
RISKY_IF_OK = {"sqli", "traversal", "cmdi", "log4shell", "sensitive_file", "shellshock"}

BRUTE_COUNT, BRUTE_WINDOW = 10, timedelta(minutes=10)
SCAN_COUNT, SCAN_WINDOW = 20, timedelta(minutes=5)
FLOOD_COUNT, FLOOD_WINDOW = 300, timedelta(minutes=1)


@dataclass
class Host:
    ip: str
    requests: int = 0
    first: object = None
    last: object = None
    attacks: Counter = field(default_factory=Counter)
    samples: dict = field(default_factory=lambda: defaultdict(list))
    succeeded: list = field(default_factory=list)
    agents: Counter = field(default_factory=Counter)
    _times: list = field(default_factory=list, repr=False)
    _logins: list = field(default_factory=list, repr=False)
    _misses: list = field(default_factory=list, repr=False)

    @property
    def score(self) -> int:
        total = 0
        for name, count in self.attacks.items():
            total += rules.points(name) + min(10, count // 5)
        if self.succeeded:
            total += 20  # the server said yes to at least one of them
        return min(100, total)

    @property
    def level(self) -> str:
        return "high" if self.score >= 50 else "medium" if self.score >= 20 else "low"


@dataclass
class Summary:
    lines: int = 0
    parsed: int = 0
    first: object = None
    last: object = None
    hosts: dict = field(default_factory=dict)
    attacks: Counter = field(default_factory=Counter)
    by_hour: Counter = field(default_factory=Counter)  # attack requests per hour

    def suspicious(self) -> list:
        found = [h for h in self.hosts.values() if h.attacks]
        return sorted(found, key=lambda h: (-h.score, -sum(h.attacks.values()), h.ip))


def analyze(entries) -> Summary:
    """entries: (Request or None, raw line) pairs, as parse.read() gives them."""
    s = Summary()
    for req, _ in entries:
        s.lines += 1
        if req is None:
            continue
        s.parsed += 1
        h = s.hosts.get(req.ip)
        if h is None:
            h = s.hosts[req.ip] = Host(req.ip)
        h.requests += 1
        if req.time:
            s.first = req.time if s.first is None or req.time < s.first else s.first
            s.last = req.time if s.last is None or req.time > s.last else s.last
            h.first = req.time if h.first is None or req.time < h.first else h.first
            h.last = req.time if h.last is None or req.time > h.last else h.last
            h._times.append(req.time)
            if req.method == "POST" and rules.LOGIN_PATH.search(req.path):
                h._logins.append(req.time)
            if req.status == 404:
                h._misses.append((req.time, req.path))
        if req.agent:
            h.agents[req.agent] += 1
        hits = rules.classify(req)
        for name in hits:
            h.attacks[name] += 1
            s.attacks[name] += 1
            if len(h.samples[name]) < 3:
                h.samples[name].append(req.raw.strip())
        if hits:
            if req.time:
                s.by_hour[req.time.strftime("%Y-%m-%d %H:00")] += 1
            if 200 <= req.status < 300 and RISKY_IF_OK & set(hits) and len(h.succeeded) < 10:
                h.succeeded.append(req.raw.strip())

    for h in s.hosts.values():
        _behavior(h, s)
    return s


def _max_in_window(times, window) -> int:
    """Largest number of events that fit inside any window of this length."""
    times = sorted(times)
    best, start = 0, 0
    for end, t in enumerate(times):
        while t - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def _behavior(h: Host, s: Summary):
    n = _max_in_window(h._logins, BRUTE_WINDOW)
    if n >= BRUTE_COUNT:
        h.attacks["brute_force"] += n
        s.attacks["brute_force"] += n
    if len(h._misses) >= SCAN_COUNT:
        # distinct missing paths inside the window
        misses = sorted(h._misses)
        best, start = 0, 0
        for end in range(len(misses)):
            while misses[end][0] - misses[start][0] > SCAN_WINDOW:
                start += 1
            best = max(best, len({p for _, p in misses[start:end + 1]}))
        if best >= SCAN_COUNT:
            h.attacks["dir_scan"] += best
            s.attacks["dir_scan"] += best
    n = _max_in_window(h._times, FLOOD_WINDOW)
    if n >= FLOOD_COUNT:
        h.attacks["flood"] += n
        s.attacks["flood"] += n
