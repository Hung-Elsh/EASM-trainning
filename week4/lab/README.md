# Week 4 capstone lab changes

Three changes after a baseline run. Each one tests one part of the monitor:

| Change | Where | Tests |
|---|---|---|
| `promo.seclab.test` → 192.168.1.251, and `promo` added to the wordlist | Kali | name search: a new name on a known host |
| A legacy CMS (static page claiming WordPress 4.7.1) on **192.168.1.253, no DNS name** | Windows | IP sweep: a new host with no name |
| `staging-redis` gets a password | Windows | a fix: `redis-no-auth` on .251 resolves |

## Expected result of the next run
```
diff:   hosts.new [192.168.1.253]   names.new [promo.seclab.test → 192.168.1.251]
        findings.new: .253 web-cms-outdated (high) + low web findings     resolved: .251 redis-no-auth
alerts: high   new-host-high-finding   finding:192.168.1.253:80:tcp:web-cms-outdated
        medium new-asset               host:192.168.1.253:new
        medium new-asset               name:promo.seclab.test
        (no alert for the Redis fix: it was never alerted, because the baseline sends none)
```
Windows' own port 5357 sometimes answers and sometimes doesn't, so a few low `web-*` findings on it may come and go.

## Windows (copy this folder to `C:\Users\<you>\seclab-week4` first)
```powershell
# As Administrator: the new IP, locked to Kali
cd $HOME\seclab-week4
powershell -ExecutionPolicy Bypass -File .\add-capstone-ip.ps1

# As your user: start the lab (week2/README.md step 6), then the CMS, then fix Redis
cd $HOME\seclab-week4
docker compose up -d
cd $HOME\seclab-week3
$env:STAGING_REDIS_PASSWORD = "<a long random value>"
docker compose -f docker-compose.yml -f ..\seclab-week4\redis-fixed.override.yml up -d staging-redis
```

## Kali (from `week1/lab`)
```bash
cat ../../week4/lab/dns/seclab-week4.conf >> dns/seclab.conf
echo promo >> wordlists/subdomains-small.txt
sh dns/stop-dns.sh; sh dns/start-dns.sh
dig +short @127.0.0.1 promo.seclab.test        # expect 192.168.1.251
redis-cli -h 192.168.1.251 PING                # expect NOAUTH
curl -s http://192.168.1.253/ | grep generator # expect WordPress 4.7.1
```
Then run the collector: `sudo systemctl start easm-collector.service`.

## Undo
```powershell
cd $HOME\seclab-week4; docker compose down
cd $HOME\seclab-week3; docker compose up -d staging-redis --force-recreate   # back to no password
powershell -ExecutionPolicy Bypass -File $HOME\seclab-week4\add-capstone-ip.ps1 -Remove   # as Administrator
```
On Kali, delete the promo lines from `dns/seclab.conf` and the wordlist, then restart the DNS.
