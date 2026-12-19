# header-guard

Audit a website's HTTP **security headers** and cookie flags, then get a score (A–F) with concrete fixes.

Checks for `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy`; flags weak CSP (`unsafe-inline`/`unsafe-eval`), short HSTS, information-disclosure headers (`Server`, `X-Powered-By`), insecure cookies (missing `Secure`/`HttpOnly`/`SameSite`), and plain-HTTP delivery.

## Install
```bash
pip install -r requirements.txt
```

## Usage
```bash
python header_guard.py example.com
python header_guard.py https://example.com --json
```

## Example
```
Target : https://example.com  [200]
Score  : 60/100  Grade: C
[HIGH  ] Missing Content-Security-Policy
         -> Restrict script/style sources to mitigate XSS
```

Exit code `1` if any high-severity issue is found (useful in CI).

## Scope & ethics
Only scan sites you own or are explicitly authorized to test. This tool only reads response headers; it sends a single GET request.

MIT licensed.
