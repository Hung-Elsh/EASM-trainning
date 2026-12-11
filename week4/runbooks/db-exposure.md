# Runbooks: database and cache exposure

Each section has the same six headings. Confirm steps only read, and read as little as possible:
a version or a list of names, never the data itself, and never a write "to test".
Replace `<ip>` with the IP from the finding.

## mysql-empty-password

### Trigger
`finding:<ip>:3306:tcp:mysql-empty-password` (critical). Alert rule `unauth-db` (high).

### Impact
Anyone who reaches 3306 logs in as that account, often `root`: read and change every database.
With `FILE` rights, `SELECT ... INTO OUTFILE` writes files on the host, and user-defined functions can run commands.

### Confirm
```
mysql -h <ip> -u root --password= -e 'SELECT CURRENT_USER(), VERSION()'
```
A result means the empty password works. `Access denied` means it does not.

### Fix
Give every account a strong password (`ALTER USER ... IDENTIFIED BY ...`), remove anonymous accounts, bind to a private interface (`bind-address`), and firewall 3306 to the app servers only.

### Verify
Run Confirm: `Access denied`. Then the next collector run with the host **up** reports it resolved, which closes the alert.

### Check for compromise
- `SELECT user, host FROM mysql.user;` for accounts nobody created.
- `SELECT * FROM mysql.func;` for unknown user-defined functions (a command-execution backdoor).
- `SHOW VARIABLES LIKE 'secure_file_priv';` and the file system for files written by the `mysql` user.
- Databases named like a ransom note, or dropped databases. Rotate the app's database credentials.

## mongodb-no-auth

### Trigger
`finding:<ip>:27017:tcp:mongodb-no-auth` (high). Alert rule `unauth-db` (high).

### Impact
Anyone can read, change or delete every collection. Open MongoDB servers are wiped and ransomed by bots within hours.

### Confirm
```
mongosh --host <ip> --quiet --eval 'db.adminCommand({listDatabases: 1, nameOnly: true})'
```
A list of database names means no auth. `requires authentication` means it is protected.

### Fix
Create an admin user, then turn on `security.authorization: enabled`, bind to a private interface (`net.bindIp`), and firewall 27017.

### Verify
Run Confirm: `requires authentication`. Then a collector run with the host up reports it resolved.

### Check for compromise
- A database or collection with a ransom note name (`READ_ME_TO_RECOVER_YOUR_DATA`, `README`) and missing data: restore from backup, never pay.
- `db.getUsers()` in each database for users nobody created.
- The MongoDB log for connections from unknown IPs. Rotate anything stored in it (sessions, tokens).

## memcached-no-auth

### Trigger
`finding:<ip>:11211:tcp:memcached-no-auth` (high). Alert rule `unauth-db` (high).

### Impact
Memcached has no real auth. Anyone who reaches it reads cached sessions, tokens and query results, and can change them (a poisoned cache entry is served to every user).

### Confirm
```
printf 'stats\r\nquit\r\n' | nc -w 3 <ip> 11211 | head -5
```
`STAT pid ...` lines mean it answers anyone. Only `stats`: never dump keys to confirm.

### Fix
Bind to localhost or a private interface (`-l 127.0.0.1`), firewall 11211, and turn UDP off (`-U 0`). Use SASL only if it must be reached over a network.

### Verify
Run Confirm from Kali: the connection is refused or times out. Then a collector run with the host up reports it resolved.

### Check for compromise
Assume everything cached was read: **invalidate sessions and rotate tokens** that were cached. Restart memcached after the fix to drop entries an attacker may have changed.

## memcached-udp

### Trigger
`finding:<ip>:11211:udp:memcached-udp` (medium).

### Impact
Memcached over UDP is a DDoS amplifier: a small spoofed request makes it send up to tens of thousands of times more data at a victim. Your server attacks someone else.

### Confirm
```
nmap -Pn -sU -p 11211 --script memcached-info <ip>
```
Server info over UDP means UDP is on. (Needs root for `-sU`.)

### Fix
Start memcached with `-U 0` (UDP off; the default since 1.5.6) and firewall UDP 11211.

### Verify
Run Confirm: no info over UDP. Then a collector run with the host up reports it resolved.

### Check for compromise
Not a data compromise. Look at outbound traffic graphs for large UDP bursts from port 11211: if there were any, your server was used in an attack and your provider may contact you.

## elasticsearch-no-auth

### Trigger
`finding:<ip>:9200:tcp:elasticsearch-no-auth` (high). Alert rule `unauth-db` (high).

### Impact
Anyone can search, read, change or delete every index. Open clusters are a leading source of public data leaks and are wiped by ransom bots.

### Confirm
```
curl -s http://<ip>:9200/
```
Cluster name and version JSON means no auth. `401` / `security_exception` means it is protected. Don't search indices to confirm.

### Fix
Turn security on (`xpack.security.enabled: true`), set the built-in user passwords, bind to a private interface (`network.host`), and firewall 9200 and 9300.

### Verify
Run Confirm: `401`. Then a collector run with the host up reports it resolved.

### Check for compromise
- `GET _cat/indices` for ransom-note indices or missing ones.
- `GET _snapshot` for snapshot repositories nobody added (a way to copy all data out).
- Proxy or audit logs for large `_search` or `_scroll` requests from unknown IPs. Rotate anything stored in it.

## postgres-exposed

### Trigger
`finding:<ip>:5432:tcp:postgres-exposed` (medium). No alert rule: it is reachable, but a password is still required.

### Impact
Anyone can try passwords, and any known PostgreSQL bug is one step away. A superuser login allows `COPY ... TO PROGRAM`, which runs commands on the host.

### Confirm
```
pg_isready -h <ip> -p 5432
```
`accepting connections` from Kali means it is reachable from outside its network.

### Fix
Firewall 5432 to the app servers, set `listen_addresses` to a private interface, and in `pg_hba.conf` require `scram-sha-256` or certificates (no `trust` lines).

### Verify
Run Confirm from Kali: `no response`. Then a collector run with the host up reports it resolved.

### Check for compromise
- The server log for many failed logins (enable `log_connections` if it is off).
- `\du` for roles nobody created, especially with `Superuser`.
- Rotate passwords that could have been guessed.

## mssql-exposed

### Trigger
`finding:<ip>:1433:tcp:mssql-exposed` (medium). No alert rule.

### Impact
Password guessing against `sa`, and if that works, `xp_cmdshell` runs commands on the host as the SQL Server service account.

### Confirm
```
nmap -Pn -p 1433 --script ms-sql-info <ip>
```
Version info from Kali means it is reachable. (Safe script: no login attempts.)

### Fix
Firewall 1433 to the app servers, disable `sa` or give it a long random password, use Windows authentication where possible, and keep `xp_cmdshell` off.

### Verify
Run Confirm from Kali: filtered. Then a collector run with the host up reports it resolved.

### Check for compromise
- The SQL Server error log for failed `sa` logins.
- `EXEC sp_configure 'xp_cmdshell';` should show `0`.
- Logins and SQL Agent jobs nobody created.

## etcd-no-auth

### Trigger
`finding:<ip>:2379:tcp:etcd-no-auth` (critical). Alert rule `unauth-db` (high).

### Impact
etcd is the Kubernetes database. Open etcd means every cluster secret (service account tokens, TLS keys, passwords) can be read, and the cluster can be changed underneath Kubernetes.

### Confirm
```
curl -s http://<ip>:2379/version
```
A version over plain HTTP from Kali means client auth is off. Reading key names is a bigger step: only with permission.

### Fix
Require client certificates (`--client-cert-auth=true` with `--trusted-ca-file`), serve only HTTPS, and firewall 2379 and 2380 to the control-plane nodes.

### Verify
Run Confirm: the plain HTTP request fails. Then a collector run with the host up reports it resolved.

### Check for compromise
Assume **every Kubernetes secret** leaked: rotate service account tokens, TLS keys and stored passwords. Look for workloads, roles or role bindings nobody created (they may have been written straight into etcd).

## redis-no-auth

### Trigger
`finding:<ip>:6379:tcp:redis-no-auth` (high). Alert rule `unauth-db` (high).

### Impact
Anyone who reaches 6379 can read and change every key: sessions, tokens, cached data. Redis is also a way onto the host itself:
- `CONFIG SET dir` and `CONFIG SET dbfilename`, then `SAVE`, write a file anywhere the Redis user can write: an SSH `authorized_keys` file, a cron file, or a web shell.
- `REPLICAOF <attacker>` makes this server copy the attacker's data (replication), which is used to plant a malicious module.
- `MODULE LOAD` loads a shared library, which runs commands as the Redis user.

### Confirm
```
redis-cli -h <ip> PING
```
`PONG` means it answers anyone. `NOAUTH Authentication required` means a password is set. Only `PING`: never read keys or change settings to confirm.

### Fix
Set a strong password (`requirepass`) or ACL users, and turn off the default user. Bind to a private interface (`bind 127.0.0.1` or the app network), keep `protected-mode yes`, and firewall 6379 to the app servers. Rename or disable `CONFIG`, `MODULE` and `REPLICAOF` (`rename-command`, or ACL rules) so a leaked password can't reach the host.

### Verify
Run Confirm: `NOAUTH`, or the connection is refused from Kali. Then a collector run with the host **up** reports it resolved, which closes the alert.

### Check for compromise
Log in with the new password and look for what an attacker leaves behind:
- `CONFIG GET dir` and `CONFIG GET dbfilename`: anything other than the normal data directory and `dump.rdb` (for example `/root/.ssh`, `/var/spool/cron`, a web root) means a file was written there. Check that path on the host.
- `INFO replication`: `role:slave` / `master_host` pointing to an unknown IP means replication was used against you.
- `MODULE LIST`: any module you didn't install is a backdoor. Restart Redis without it and rebuild the host.
- On the host: `authorized_keys` and cron files containing Redis data (binary junk around a key or a command line).
- Assume every key was read: invalidate sessions and rotate tokens stored in Redis.
