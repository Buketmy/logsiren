"""Reads web server access logs (Apache/Nginx combined or common format, IIS W3C)."""

from __future__ import annotations

import gzip
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import unquote_plus


@dataclass
class Request:
    ip: str
    time: datetime | None
    method: str
    path: str
    status: int
    size: int
    agent: str
    raw: str

    @property
    def decoded(self) -> str:
        # attackers often encode twice, so decode twice
        return unquote_plus(unquote_plus(self.path))


# 203.0.113.9 - - [14/Oct/2026:10:22:01 +0300] "GET /a?b=1 HTTP/1.1" 200 512 "ref" "agent"
COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<agent>[^"]*)")?'
)


def _apache_time(text: str):
    try:
        return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None


def parse_line(line: str, fields=None):
    """One log line to a Request, or None if it is not a request line."""
    line = line.rstrip("\r\n")
    if not line or line.startswith("#"):
        return None
    if fields:
        return _parse_w3c(line, fields)
    m = COMBINED.match(line)
    if not m:
        return None
    parts = m.group("req").split(" ")
    method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("", m.group("req"))
    size = m.group("size")
    return Request(
        ip=m.group("ip"),
        time=_apache_time(m.group("time")),
        method=method.upper(),
        path=path,
        status=int(m.group("status")),
        size=int(size) if size.isdigit() else 0,
        agent=m.group("agent") or "",
        raw=line,
    )


def _parse_w3c(line: str, fields: list):
    values = line.split(" ")
    if len(values) != len(fields):
        return None
    row = dict(zip(fields, values))
    path = row.get("cs-uri-stem", "")
    query = row.get("cs-uri-query", "-")
    if query and query != "-":
        path += "?" + query
    when = None
    if row.get("date") and row.get("time"):
        try:
            when = datetime.strptime(row["date"] + " " + row["time"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    status = row.get("sc-status", "0")
    size = row.get("sc-bytes", "0")
    return Request(
        ip=row.get("c-ip", "-"),
        time=when,
        method=row.get("cs-method", "").upper(),
        path=path,
        status=int(status) if status.isdigit() else 0,
        size=int(size) if size.isdigit() else 0,
        agent=row.get("cs(User-Agent)", "").replace("+", " "),
        raw=line,
    )


def read(path: str):
    """Yields (Request or None, line) for every line; gzip logs work too."""
    opener = gzip.open if path.endswith(".gz") else open
    fields = None
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#Fields:"):
                fields = line.split(":", 1)[1].split()
                continue
            yield parse_line(line, fields), line
