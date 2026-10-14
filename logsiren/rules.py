"""What a single request can tell: which attack it looks like."""

from __future__ import annotations

import re

# name -> (points, pattern on the decoded path)
PATH_RULES = {
    "sqli": (20, re.compile(
        r"union(\s|/\*.*?\*/)+(all\s+)?select|'\s*or\s*'?\d+'?\s*=\s*'?\d+|\bor\s+1\s*=\s*1|sleep\(\s*\d+\s*\)"
        r"|benchmark\(|information_schema|xp_cmdshell|waitfor\s+delay|extractvalue\(|updatexml\(|'\s*--",
        re.I)),
    "xss": (15, re.compile(
        r"<\s*script|javascript:|on(error|load|mouseover|focus)\s*=|alert\s*\(|document\.cookie|<\s*svg|<\s*img[^>]+src",
        re.I)),
    "traversal": (20, re.compile(
        r"(\.\./){2,}|(\.\.\\){2,}|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|php://|file://|/proc/self/environ",
        re.I)),
    "cmdi": (25, re.compile(
        r"[;|`]\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b|\$\((id|whoami|uname|curl|wget)|/bin/(ba)?sh|cmd\.exe|powershell",
        re.I)),
    "log4shell": (30, re.compile(r"\$\{\s*(jndi|\$\{)|\$\{lower:|\$\{env:", re.I)),
    "sensitive_file": (10, re.compile(
        r"/\.env\b|/\.git/|/\.svn/|/\.aws/|/\.ssh/|id_rsa|/wp-config\.php|\.(bak|old|swp|sql|tar\.gz)(\?|$)"
        r"|/phpinfo\.php|/server-status|/\.ds_store|/backup(\.zip|\.tar|/)|/config\.(php|json|yml)",
        re.I)),
    "admin_probe": (3, re.compile(
        r"^/(wp-admin|wp-login\.php|phpmyadmin|pma|admin|administrator|manager/html|xmlrpc\.php|cpanel)(/|\?|$)", re.I)),
}

AGENT_RULES = {
    "shellshock": (30, re.compile(r"\(\)\s*\{\s*:;\s*\};")),
    "log4shell": (30, re.compile(r"\$\{\s*jndi:", re.I)),
    "scanner": (15, re.compile(
        r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|dirb/|ffuf|wfuzz|wpscan|acunetix|nessus|openvas|"
        r"hydra|feroxbuster|netsparker|w3af|jaeles", re.I)),
}

LOGIN_PATH = re.compile(r"login|signin|sign-in|wp-login|/auth|giris|oturum|/session", re.I)


def classify(req) -> list:
    """Attack names this request matches, strongest first."""
    hits = []
    text = req.decoded
    for name, (_, pattern) in PATH_RULES.items():
        if pattern.search(text):
            hits.append(name)
    for name, (_, pattern) in AGENT_RULES.items():
        if pattern.search(req.agent) and name not in hits:
            hits.append(name)
    return sorted(hits, key=lambda n: -points(n))


def points(name: str) -> int:
    if name in PATH_RULES:
        return PATH_RULES[name][0]
    if name in AGENT_RULES:
        return AGENT_RULES[name][0]
    return BEHAVIOR_POINTS.get(name, 0)


BEHAVIOR_POINTS = {"brute_force": 50, "dir_scan": 20, "flood": 20}
