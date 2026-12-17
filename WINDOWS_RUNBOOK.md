# Network Sentinel — Windows Start / Stop Runbook

This runbook explains how to start and stop Network Sentinel on Windows, and how
to run a safe, isolated test instance that never touches the original database.

> Safety: the original `network_system.db` and the final delivery folder must not
> be modified during testing. Use a disposable TEMP database and a non-5000 port
> for all acceptance tests.

## 1. Prerequisites

- Python 3.14+
- A virtual environment in `.venv` (see README for creation)

## 2. Start (production-style, port 5000)

```powershell
# From the project folder
.\.venv\Scripts\python.exe app.py
```

- Serves on http://127.0.0.1:5000
- Uses the project database `network_system.db`
- Set `SECRET_KEY` before running in production (see README).

## 3. Stop

- Press `Ctrl+C` in the terminal running the app.
- If a background process was started, stop it from the terminal or Task Manager.

## 4. Safe isolated test instance (recommended for verification)

Use a disposable TEMP database and a non-5000 port (e.g. 5001). This never
modifies the original database or the final delivery folder.

```powershell
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:NETWORK_SENTINEL_DISABLE_BACKUP_WORKER = "1"
$env:NETWORK_SENTINEL_DATABASE = "$env:TEMP\ns_test.db"
# Run the app on port 5001 via a small launcher, e.g.:
#   python -c "import app; app.app.run(host='127.0.0.1', port=5001, use_reloader=False)"
```

- Serves on http://127.0.0.1:5001
- Uses only the TEMP database; the original database is untouched.
- Stop with `Ctrl+C`.

## 5. What each mode does

- **Production (port 5000):** real project database. Use only when you intend to
  run the real application.
- **Test (port 5001 + TEMP DB):** disposable data. Use for demos and acceptance.

## 6. Troubleshooting

- **Port already in use:** stop the other process or use a different port.
- **Stale server / wrong templates:** confirm you launched from this project
  folder and restarted after edits; the app runs with `use_reloader=False`.
- **Accidental original-DB use:** verify `NETWORK_SENTINEL_DATABASE` is set to a
  TEMP path before starting a test instance.