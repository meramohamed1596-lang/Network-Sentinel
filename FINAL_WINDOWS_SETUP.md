# FINAL WINDOWS SETUP — Network Sentinel

**Delivery folder:** `C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-final-20261125`

## Prerequisites
- Python 3.14+ (a working venv with the dependencies is at
  `C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-github\.venv`).
- Dependencies (see `requirements.txt`): Flask 2.3.3, Werkzeug 3.0.1, streamlit>=1.26.0.

## First-time database initialization
The delivery database (`network_system.db`) is already migrated (schema ready, no pending migrations).
If you ever need to initialize or re-apply migrations on a copy, run from the delivery folder:

```powershell
$py = "C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-github\.venv\Scripts\python.exe"
Set-Location "C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-final-20261125"

# Create the base schema if the DB does not exist yet
& $py -c "import network_core; network_core.init_db()"

# Apply the additive migrations to the delivery DB (safe to re-run)
& $py -m migrations.001_internal_simulation network_system.db --apply-to-project-database
& $py -m migrations.002_network_consistency network_system.db --apply-to-project-database
& $py -m migrations.003_automation_monitoring_security network_system.db --apply-to-project-database
```

## Start the application
```powershell
$py = "C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-github\.venv\Scripts\python.exe"
Set-Location "C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-final-20261125"

# Optional but recommended for production (stable sessions/CSRF)
$env:SECRET_KEY = "replace-with-a-long-random-secret"

& $py app.py
```
Then open: http://127.0.0.1:5000

> If port 5000 is already in use by a stale instance, stop that process first
> (e.g. `Stop-Process -Id <pid> -Force`) or change the port in `app.py`.

## Optional: point at a different database (isolation)
```powershell
$env:NETWORK_SENTINEL_DATABASE = "C:\path\to\copy\network_system.db"
& $py app.py
```

## Run the test suite
```powershell
$py = "C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-github\.venv\Scripts\python.exe"
Set-Location "C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-final-20261125"
& $py -m unittest discover -s tests
```
The suite is fully isolated: every test (and the Streamlit import subprocess)
uses a throwaway database, so `network_system.db` is never opened or modified.

## Optional: real-browser verification
Browser automation uses Playwright/Chromium (already installed in the venv).
Point the app at a temporary database and drive it with Playwright; see
`FINAL_SYSTEM_ACCEPTANCE_REPORT.md` for the checks that were run.

## Notes
- No EVE-NG, GNS3, or NetBox is required.
- Optional monitoring tools (TShark/Suricata) are detected automatically; the app works without them.
- Do not delete `network_system.db` or `backups\network_system.pre-migration-003.db`.