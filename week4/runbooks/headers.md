# Runbooks: HTTP security headers

Each section has the same six headings. Confirm steps only read (`curl -sI` sends HEAD).
Replace `<host>` with the name from the finding (`names`), or the IP if it has none.

## web-missing-security-headers

### Trigger
`finding:<ip>:<port>:tcp:web-missing-security-headers` (low). No alert rule sends this one on its own.

### Impact
Without `X-Frame-Options` / CSP `frame-ancestors`, any site can frame the page (clickjacking).
Without `X-Content-Type-Options: nosniff`, browsers may guess content types and run uploads as script.
Without a `Content-Security-Policy`, one XSS bug can load any script from anywhere.
Missing headers are not a break-in by themselves: they make other bugs worse.

### Confirm
```
curl -sI https://<host>/ | grep -i -E 'x-frame-options|x-content-type-options|content-security-policy'
```
No output for a header means it is missing. Check the main page and one logged-in page.

### Fix
Add at the web server or the app, for every response:
```
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
```
Start CSP in `Content-Security-Policy-Report-Only` mode if the app loads scripts from other sites.

### Verify
Run Confirm again: all three headers are present. Then the next collector run with the host **up** reports the finding as resolved.

### Check for compromise
Usually nothing to clean up. If the same host also has an XSS finding (`web-reflected-xss`), work that runbook as the incident: these headers were the second line of defence.

## web-cookie-no-httponly

### Trigger
`finding:<ip>:<port>:tcp:web-cookie-no-httponly` (medium).

### Impact
A session cookie without `HttpOnly` can be read by JavaScript, so any XSS steals logged-in sessions.
Without `Secure` it is also sent over plain HTTP; without `SameSite` it rides along on cross-site requests (CSRF).

### Confirm
```
curl -sI https://<host>/login | grep -i '^set-cookie'
```
Look at the session cookie: `HttpOnly`, `Secure` and `SameSite` should all be in the line.

### Fix
In the app's session settings, mark the session cookie `HttpOnly; Secure; SameSite=Lax` (or `Strict` for admin apps).
Flask example: `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SECURE = True`, `SESSION_COOKIE_SAMESITE = "Lax"`.

### Verify
Log in again (old cookies keep their old flags) and run Confirm. Then wait for a collector run with the host up to report it resolved.

### Check for compromise
If any XSS existed on this site while the flag was missing, assume sessions were stolen: **invalidate all sessions** (rotate the session secret) so every user logs in again. Look in access logs for one session used from two different IPs.

## web-cors-wildcard

### Trigger
`finding:<ip>:<port>:tcp:web-cors-wildcard` (low).

### Impact
`Access-Control-Allow-Origin: *` lets any site **read** responses. Browsers refuse `*` together with credentials, so the real danger is a server that **reflects** the request's `Origin` and also sends `Access-Control-Allow-Credentials: true`: then any site can read a logged-in user's data.
CORS only controls reading. It never stops a request from being sent (that is CSRF).

### Confirm
```
curl -sI -H 'Origin: https://evil.example' https://<host>/api/ | grep -i '^access-control-allow'
```
`*` is the low finding. `https://evil.example` echoed back **plus** `allow-credentials: true` is high: escalate.

### Fix
Allow a fixed list of trusted origins and compare exactly (no "ends with" matching: `evil-example.com` ends with `example.com`).
Only send `Allow-Credentials: true` for origins on that list.

### Verify
Run Confirm with an untrusted origin: no `access-control-allow-origin` for it. Then a collector run with the host up reports it resolved.

### Check for compromise
Only if Confirm showed a reflected origin with credentials: look in access logs for API calls with an `Origin` or `Referer` from sites you don't know, and treat the data those endpoints return as exposed.

## web-version-disclosure

### Trigger
`finding:<ip>:<port>:tcp:web-version-disclosure` (low).

### Impact
`Server: nginx/1.18.0` or `X-Powered-By: PHP/7.2` tells an attacker which public exploits to try first. It is a signpost, not a hole.

### Confirm
```
curl -sI http://<host>/ | grep -i -E '^server:|^x-powered-by:'
```

### Fix
nginx: `server_tokens off;`. Apache: `ServerTokens Prod` and `ServerSignature Off`. PHP: `expose_php = Off`. Remove `X-Powered-By` in the app framework.

### Verify
Run Confirm: no version numbers. Then a collector run with the host up reports it resolved.

### Check for compromise
Nothing to clean up from the header itself. The real follow-up: look up the version that **was** shown against known CVEs. If it is outdated (for example `nginx-outdated` or `apache-cve-2021-41773` also fired), upgrade and work that runbook.

## tls-missing-hsts

### Trigger
`finding:<ip>:443:tcp:tls-missing-hsts` (low). Only meaningful on HTTPS: HSTS sent over plain HTTP is ignored by browsers.

### Impact
Without `Strict-Transport-Security`, a user who types the bare name gets plain HTTP first. On hostile Wi-Fi an attacker can keep them on HTTP (SSL stripping) and read or change the traffic.

### Confirm
```
curl -sI https://<host>/ | grep -i '^strict-transport-security'
```

### Fix
Send on HTTPS responses: `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
Start with a short `max-age` (300) if any subdomain still lacks HTTPS: browsers remember the header and will refuse plain HTTP for that long.

### Verify
Run Confirm over HTTPS. Then a collector run with the host up reports it resolved.

### Check for compromise
Nothing to clean up on the server. If users logged in over hostile networks while it was missing and the site also served a plain HTTP login, rotate those users' passwords.
