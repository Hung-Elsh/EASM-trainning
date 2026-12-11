# Runbooks: TLS

Each section has the same six headings. Confirm steps only read: a handshake and the certificate.
Replace `<ip>` and `<host>` with the values from the finding. HSTS lives in `headers.md` (it is a header).

## tls-cert-expired

### Trigger
`finding:<ip>:<port>:tcp:tls-cert-expired` (medium). Alert rules `expired-tls` (medium), or `expired-tls-sensitive` (high) when a login or admin banner is on the same port.

### Impact
Browsers show a full-page warning. Users learn to click through warnings, which is exactly what an attacker in the middle needs.
Scripts and other services that talk to it either break, or someone "fixes" them by turning certificate checks off.

### Confirm
```
openssl s_client -connect <ip>:<port> -servername <host> </dev/null 2>/dev/null | openssl x509 -noout -subject -dates
```
`notAfter` in the past means expired. Check the right name with `-servername`: one IP can serve several certificates.

### Fix
Renew the certificate and install the full chain, then reload the service.
Automate renewal (ACME: certbot or the web server's built-in client) and alert 21 days before `notAfter`, so it cannot happen again.

### Verify
Run Confirm: `notAfter` is in the future. Then a collector run with the host **up** reports it resolved, which closes the alert.

### Check for compromise
The lasting damage is usually in the **clients**: find anything that was changed to cope, such as `curl -k`, `verify=False`, or "trust all certificates" settings, and turn verification back on. Those workarounds outlive the expired certificate.

## tls-cert-self-signed

### Trigger
`finding:<ip>:<port>:tcp:tls-cert-self-signed` (low).

### Impact
Nobody can tell this certificate from one an attacker made, so users and clients either click through warnings or turn checks off. That removes the protection TLS was meant to give.

### Confirm
```
openssl s_client -connect <ip>:<port> -servername <host> </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer
```
`subject` and `issuer` the same means self-signed.

### Fix
Public names: a certificate from a public CA (ACME). Internal-only services: a certificate from your own internal CA, with that CA installed on the clients. Not a self-signed certificate per service.

### Verify
Run Confirm: the issuer is the CA. A client with default settings connects without warnings. Then a collector run with the host up reports it resolved.

### Check for compromise
As for expired certificates: find clients that turned verification off or pinned the self-signed certificate, and fix them. Pinned certificates break silently at the next change.

## tls-old-protocol

### Trigger
`finding:<ip>:<port>:tcp:tls-old-protocol` (medium).

### Impact
SSLv3, TLS 1.0 and TLS 1.1 have known attacks (POODLE, BEAST) and weak hashes. A client and server that both still allow them can be pushed down to them.

### Confirm
```
nmap -Pn -p <port> --script ssl-enum-ciphers <ip>
```
Look for `TLSv1.0` or `TLSv1.1` sections in the output. (nmap's script only handshakes; it sends no data.)

### Fix
Allow only TLS 1.2 and 1.3. nginx: `ssl_protocols TLSv1.2 TLSv1.3;`. Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`.
Before you switch, check for old clients that still need TLS 1.0 (old Java, embedded devices) and plan their upgrade.

### Verify
Run Confirm: only `TLSv1.2` and `TLSv1.3` sections. Then a collector run with the host up reports it resolved.

### Check for compromise
Exploiting these needs an attacker in the network path, so there is rarely anything on the server to clean. If sensitive logins crossed untrusted networks while it was open, rotate those credentials.

## tls-weak-ciphers

### Trigger
`finding:<ip>:<port>:tcp:tls-weak-ciphers` (medium).

### Impact
Ciphers graded below A or B (RC4, 3DES, export, no forward secrecy) can be broken or let recorded traffic be decrypted later if the server key ever leaks.

### Confirm
```
nmap -Pn -p <port> --script ssl-enum-ciphers <ip>
```
Each cipher has a grade; the lowest grade is shown at the end (`least strength`).

### Fix
Use a modern cipher list (Mozilla "intermediate" profile): ECDHE key exchange with AES-GCM or ChaCha20 only, and let the server choose the order.

### Verify
Run Confirm: `least strength: A`. Then a collector run with the host up reports it resolved.

### Check for compromise
Without forward secrecy, recorded traffic can be decrypted with the server's private key. If that key may have leaked (it sat on a host with another compromise), **replace the key and certificate**, not just the cipher list.
