# Running the demo on the Windows laptop alone

Use this when only the Windows target laptop is available. Kali isn't there, so there's no live scan. The demo replays the last real scan instead: the dashboard reads the saved result, and the containers keep their logs from when Kali scanned them.

## Before you leave (on the home network)
1. **Run a fresh scan from Kali and keep its terminal output.** From `week2/` on Kali:
   ```bash
   sudo .venv/bin/python scripts/python/dummy_pipeline.py 2>&1 | tee scans/pipeline-run.log
   ```
   While it runs, record the Windows side too. In PowerShell, from the targets folder:
   ```powershell
   docker compose logs -f --timestamps | Tee-Object -FilePath scan-traffic.log
   ```
   Press Ctrl+C there when the scan finishes.
2. **Copy the results to Windows.** Both files are gitignored, so they never reach GitHub:
   - `week2/scans/pipeline_result.json`
   - `week2/scans/pipeline-run.log`

   Put them in `week2\scans\` inside the Windows clone. Use USB, or run this from Kali:
   ```bash
   scp week2/scans/pipeline_result.json week2/scans/pipeline-run.log <user>@192.168.1.250:<clone>/week2/scans/
   ```
3. **Stop the containers with `stop`, not `down`.** `docker compose stop` keeps the containers and their logs. `down` deletes both.
4. **Test the whole demo once** with the steps below.

## One-time setup on Windows
```powershell
git clone https://github.com/Hung-Elsh/EASM-trainning.git
cd EASM-trainning\week2
py -m venv .venv
.venv\Scripts\pip install -r requirements.txt
copy .env.example .env
```
If PowerShell blocks scripts, you don't need to activate the venv: call `.venv\Scripts\python` directly, as shown here.

## Lock the targets to this laptop only
On an unfamiliar network, nothing else may reach the vulnerable containers. Run in an **admin** PowerShell:
```powershell
Disable-NetFirewallRule -DisplayName "SecLab targets (Kali only)"
Get-NetFirewallRule -DisplayName "SecLab targets*" | Select-Object DisplayName, Enabled, Action
```
The remaining "block others" rule stops every remote address, but `localhost` still works. Turn the rule back on at home with `Enable-NetFirewallRule`.

If you don't plan to show the containers, simply don't start them.

## The demo
**1. Code and history.** Open the repo in VS Code, or on GitHub. Good files to show:
- `week2/rules/rules.json`: rules as data.
- `week2/scripts/python/rule_engine.py`: the engine.
- `week2/tests/fixtures/`: the answer-key test.

**2. Tests.** These run with no network:
```powershell
cd week2
.venv\Scripts\python -m unittest discover tests
```

**3. Dashboard:**
```powershell
.venv\Scripts\python webapp\app.py
```
Open http://127.0.0.1:5000. If the page says the results file is missing, check that `week2\scans\pipeline_result.json` is there.

The API can be shown on its own too:
```powershell
curl.exe -s http://127.0.0.1:5000/api/summary
```

**4. The recorded scan.** Open `week2\scans\pipeline-run.log`, plus `scan-traffic.log` if you recorded it. The log shows the pipeline stages: resolve, sweep, nmap, NSE, findings.

**5. Live target logs (optional).** In the targets folder:
```powershell
docker compose start vulnshop web apache
docker compose logs -f vulnshop
```
In a second terminal, send requests the scanner would send, and watch them appear in the logs:
```powershell
curl.exe -s "http://localhost:8000/product?id=1'"              # SQL error -> SQL injection finding
curl.exe -s "http://localhost:8000/page?file=../../../../etc/passwd"  # path traversal
curl.exe -s http://localhost:8000/.env                          # leaked secrets file
```
To show the requests from the real scan, run `docker compose logs --since 24h vulnshop`.

**When you're done:** `docker compose stop`.
