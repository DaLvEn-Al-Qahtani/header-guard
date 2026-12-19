#!/usr/bin/env python3
"""header-guard: audit HTTP security headers and cookie flags of a website."""
import argparse
import json
import sys

import requests

CHECKS = {
    "Strict-Transport-Security": ("high", "Enforce HTTPS: max-age=31536000; includeSubDomains"),
    "Content-Security-Policy": ("high", "Restrict script/style sources to mitigate XSS"),
    "X-Content-Type-Options": ("medium", "Set to 'nosniff'"),
    "X-Frame-Options": ("medium", "Set to DENY or SAMEORIGIN (or CSP frame-ancestors)"),
    "Referrer-Policy": ("low", "e.g. strict-origin-when-cross-origin"),
    "Permissions-Policy": ("low", "Disable unneeded browser features"),
    "Cross-Origin-Opener-Policy": ("low", "e.g. same-origin"),
}
LEAKY = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]
COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "ok": "\033[92m", "end": "\033[0m"}


def audit(url, timeout=10):
    r = requests.get(url, timeout=timeout, allow_redirects=True,
                     headers={"User-Agent": "header-guard/1.0"})
    h = r.headers
    findings = []
    for name, (sev, fix) in CHECKS.items():
        if name not in h:
            findings.append({"severity": sev, "issue": f"Missing {name}", "fix": fix})
    csp = h.get("Content-Security-Policy", "")
    if "unsafe-inline" in csp or "unsafe-eval" in csp:
        findings.append({"severity": "medium", "issue": "CSP allows unsafe-inline/unsafe-eval",
                         "fix": "Use nonces or hashes instead"})
    hsts = h.get("Strict-Transport-Security", "")
    if hsts and "max-age=" in hsts:
        try:
            age = int(hsts.split("max-age=")[1].split(";")[0].strip())
            if age < 15552000:
                findings.append({"severity": "low", "issue": f"HSTS max-age too short ({age})",
                                 "fix": "Use at least 6 months (15552000)"})
        except ValueError:
            pass
    for name in LEAKY:
        if name in h:
            findings.append({"severity": "low", "issue": f"Information disclosure: {name}: {h[name]}",
                             "fix": f"Remove or mask the {name} header"})
    for c in r.cookies:
        flags = []
        if not c.secure:
            flags.append("Secure")
        if not c.has_nonstandard_attr("HttpOnly") and not c.has_nonstandard_attr("httponly"):
            flags.append("HttpOnly")
        if not any(c.has_nonstandard_attr(k) for k in ("SameSite", "samesite")):
            flags.append("SameSite")
        if flags:
            findings.append({"severity": "medium", "issue": f"Cookie '{c.name}' missing {', '.join(flags)}",
                             "fix": "Set Secure; HttpOnly; SameSite=Lax/Strict"})
    if r.url.startswith("http://"):
        findings.append({"severity": "high", "issue": "Site served over plain HTTP", "fix": "Redirect to HTTPS"})
    return r, findings


def score(findings):
    weights = {"high": 20, "medium": 10, "low": 4}
    s = max(0, 100 - sum(weights[f["severity"]] for f in findings))
    grade = "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"
    return s, grade


def main():
    ap = argparse.ArgumentParser(description="Audit HTTP security headers")
    ap.add_argument("url")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--timeout", type=int, default=10)
    a = ap.parse_args()
    url = a.url if a.url.startswith("http") else "https://" + a.url
    try:
        r, findings = audit(url, a.timeout)
    except requests.RequestException as e:
        sys.exit(f"[!] Request failed: {e}")
    s, grade = score(findings)
    if a.json:
        print(json.dumps({"url": r.url, "status": r.status_code, "score": s, "grade": grade,
                          "findings": findings}, indent=2))
        return
    print(f"\n  Target : {r.url}  [{r.status_code}]")
    print(f"  Score  : {s}/100  Grade: {grade}\n")
    if not findings:
        print(f"  {COLORS['ok']}No issues found{COLORS['end']}")
    for f in sorted(findings, key=lambda x: ["high", "medium", "low"].index(x["severity"])):
        c = COLORS[f["severity"]]
        print(f"  {c}[{f['severity'].upper():6}]{COLORS['end']} {f['issue']}\n           -> {f['fix']}")
    sys.exit(1 if any(f["severity"] == "high" for f in findings) else 0)


if __name__ == "__main__":
    main()
