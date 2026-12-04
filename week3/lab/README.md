# Week 3 lab: three target hosts on one Windows laptop

Week 2 had one target IP (192.168.1.250). Week 3 needs three, so the Windows laptop gets two more
addresses and each address publishes its own containers:

| IP | Names (DNS) | Role | Services |
|---|---|---|---|
| 192.168.1.250 | win, www, mail, ... | week 2 targets | unchanged, now pinned to .250 |
| 192.168.1.251 | legacy, beta | forgotten staging box | web 80, SSH 2222, Redis 6379 |
| 192.168.1.252 | db, sql | database host | Postgres 5432, MongoDB 27017, admin UI 8080 |

## Why not macvlan
Docker Desktop runs containers inside a VM (WSL2). A macvlan network would attach to the VM's
virtual card, not the laptop's Wi-Fi, so Kali couldn't reach it. Instead:
1. The Wi-Fi adapter gets extra IPs (`add-lab-ips.ps1`).
2. Every container publishes on **one** IP (`"192.168.1.251:6379:6379"`), so each IP looks like a separate machine.
3. Week 2 used `"6379:6379"`, which means **every** IP. Without a change, .251 and .252 would also answer
   with all of week 2's services. `week2-pin-250.override.yml` pins week 2 to .250 without editing week 2's files.

## Files
| File | Runs on | Does |
|---|---|---|
| `add-lab-ips.ps1` | Windows (Admin) | Adds .251 and .252 to the adapter that has .250; `-Remove` undoes it |
| `firewall-week3.ps1` | Windows (Admin) | Closes **every** port on .251 and .252 to everyone except Kali, then prints internet-exposure checks |
| `week2-pin-250.override.yml` | Windows | Pins week 2's ports to .250 (generated from week 2's compose file) |
| `docker-compose.yml`, `staging/` | Windows | The new targets for .251 and .252 |
| `dns/seclab-week3.conf` | Kali | DNS records for the new names |

## Before you start
- **.251 and .252 must be free.** The router's DHCP pool is .2 to .247, so they are outside it. The script also pings each address and stops if anything answers.
- **Windows' IPv4 is static** (set in week 1). The script checks this, because extra IPs need a static configuration.
- **Docker Compose 2.24 or newer**, for `!override`: run `docker compose version`.
- **Firewall:** week 2's `firewall.ps1` rules match on port, not on local address, so they already cover .251 and .252. Every port used here (80, 2222, 6379, 5432, 27017, 8080) is in its list. Don't run the new targets unless those rules exist: `Get-NetFirewallRule -DisplayName "SecLab targets*"`.

## Set up
On Windows the folders sit side by side in your home folder:
```
C:\Users\<you>\
├── seclab-targets\     # week 2 (from week2/lab/targets, see week2/README.md step 2)
└── seclab-week3\       # this folder (week3/lab)
```

**Copy from Kali** (as in week 2: use the full Windows path, and if `seclab-week3` already exists,
delete it first, or scp nests the new copy inside it as `seclab-week3\lab`):
```bash
scp -r ~/Projects/Security/training/week3/lab <user>@192.168.1.250:C:/Users/<you>/seclab-week3
```

**On Windows, in PowerShell as Administrator:**
```powershell
# 1. Add the IPs, then lock them to Kali (week 2's firewall.ps1 must already have run)
cd $HOME\seclab-week3
powershell -ExecutionPolicy Bypass -File .\add-lab-ips.ps1
powershell -ExecutionPolicy Bypass -File .\firewall-week3.ps1

# 2. Restart week 2, pinned to .250 (add --profile heavy to both lines if you use that profile)
cd $HOME\seclab-targets
docker compose down
docker compose -f docker-compose.yml -f ..\seclab-week3\week2-pin-250.override.yml up -d

# 3. Start the week 3 targets
cd $HOME\seclab-week3
docker compose up -d

# 4. Check: each port should listen on ONE address, not 0.0.0.0
netstat -ano | findstr /R "192.168.1.25[012]:6379 0.0.0.0:6379"
```
In step 4 you should see `192.168.1.250:6379` (week 2's Redis) and `192.168.1.251:6379` (staging Redis), and no `0.0.0.0:6379`.

**On Kali (from `week1/lab`):**
```bash
# 5. Add the DNS records and restart the lab DNS
cat ../../week3/lab/dns/seclab-week3.conf >> dns/seclab.conf
sh dns/start-dns.sh
dig +short @127.0.0.1 legacy.seclab.test      # expect 192.168.1.251
dig +short @127.0.0.1 db.seclab.test          # expect 192.168.1.252

# 6. Reachability and isolation (only these three IPs, all in scope)
nmap -Pn -p 21,80,2222,6379 192.168.1.251     # 80, 2222, 6379 open; 21 filtered (FTP is week 2's, on .250 only)
nmap -Pn -p 5432,8080,27017 192.168.1.252     # all open
```
Then add the new rows to `week1/lab/NETWORK.md`, and reserve .251 and .252 on the router as its "adding a device" steps say.

## Scanning them
The week 2 pipeline scans the IPs behind the names in `week1/scans/subdomains.json`. Find the new
names the same way you found the old ones (gobuster against the lab DNS), then run the pipeline as usual.

## Undo
```powershell
# Windows: stop week 3, put week 2 back to its normal compose file, remove the IPs
cd $HOME\seclab-week3
docker compose down
cd $HOME\seclab-targets
docker compose down; docker compose up -d
cd $HOME\seclab-week3
powershell -ExecutionPolicy Bypass -File .\add-lab-ips.ps1 -Remove
Remove-NetFirewallRule -DisplayName "SecLab week3 IPs*"
```
On Kali, delete the week 3 lines from `dns/seclab.conf` and restart the DNS.

## Troubleshooting
- **`cannot assign requested address` when starting a container:** the IP isn't on the adapter yet. Run step 1.
- **Port already in use on .251 or .252:** week 2 was started without the override, so it holds the port on every IP. Redo step 2.
- **Port in use by a real Windows service:** UDP 123 is Windows Time (`w32time`); 5432 may be a dev PostgreSQL
  (`postgresql-x64-16`). Stop it while the lab runs and note its start type, so you can put it back afterwards.
- **`error getting credentials ... logon session does not exist`:** you ran `docker compose` over SSH. Docker Desktop
  gets credentials through your desktop logon, so pull the images at the laptop itself (`docker compose pull`).
- **`file not found` for the override in step 2:** the two folders aren't side by side in your home folder. Check `dir $HOME\seclab-week3\week2-pin-250.override.yml`.
- **Port 22 or 3389:** don't publish these on the new IPs. Windows' own OpenSSH and Remote Desktop listen on every address, which is why SSH here uses 2222.

## Safety
- Only Kali may reach these services: the Windows Firewall rules from week 2, plus Kali's `labguard`.
- Never forward these ports on the router. The lab must not be reachable from the internet.
- Every password, token and customer row in `staging/` is fake.
