# Collector service and timer

`easm-collector.service` runs one collector pass: `week4/scripts/python/collector_main.py` with the week 2 venv.
`easm-collector.timer` starts it every day at 10:00 (plus up to 15 minutes of random delay).
The service runs as `elliot` and gets only `CAP_NET_RAW` and `CAP_NET_ADMIN` for masscan and nmap, not root.
That way the files in `week4/data/` stay owned by `elliot`, so the dashboard and `alerts_cli.py ack` can still use them.

## Before a run
The lab DNS must answer, because discovery resolves `week1/scans/subdomains.json` through it:
```bash
dig +short @127.0.0.1 admin.seclab.test      # expect 192.168.1.250
```

## Install (needs sudo)
```bash
cd ~/Projects/Security/training/week4/systemd
sudo cp easm-collector.service easm-collector.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

## One test run, by hand
```bash
sudo systemctl start easm-collector.service     # waits until the run ends (Type=oneshot): 20+ minutes
systemctl status easm-collector.service          # exit code: 0 ok, 2 partial, 3 skipped
journalctl -u easm-collector.service -e          # the collector's log
ls ~/Projects/Security/training/week4/data/history/
```
The first run is a baseline: it saves a snapshot and sends no alerts.

## Turn the daily timer on or off
```bash
sudo systemctl enable --now easm-collector.timer
systemctl list-timers easm-collector.timer
sudo systemctl disable --now easm-collector.timer
```

## Exit codes
| Code | Meaning | systemd |
|---|---|---|
| 0 | ok | success |
| 1 | failed, or no host up (nothing saved) | failed |
| 2 | partial: at least one host errored | failed, so it shows in `systemctl --failed` |
| 3 | skipped: another run holds the lock | success (`SuccessExitStatus=3`) |
| 4 | refused: the scope is outside 192.168.1.248/29 | failed |

## Remove
```bash
sudo systemctl disable --now easm-collector.timer
sudo rm /etc/systemd/system/easm-collector.{service,timer}
sudo systemctl daemon-reload
```
