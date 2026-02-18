# depwatch-audit

Dependency vulnerability scanner for Python and Node projects.

It discovers projects in one or more root folders, runs:
- `pip-audit` for Python dependencies
- `npm audit --omit=dev` for Node dependencies

Then it writes per-run logs and optionally posts a summary to Discord.

## Features
- Multi-root scanning (colon-separated paths)
- JSON + text reports per run
- Auditable command metadata (argv, cwd, timestamps, exit codes)
- Optional Discord webhook notifications
- Safe defaults: read-only scanning, no exploitation behavior

## Requirements
- Python 3.10+
- `requests`
- `npm` (optional, for Node projects)
- `pip-audit` (optional, for Python projects)

Install Python dependencies:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## Usage

### 1. Set which folders contain your projects
Use `DEPENDENCY_SCAN_ROOTS` as a colon-separated list:

```bash
export DEPENDENCY_SCAN_ROOTS="$HOME/projects:$HOME/work"
```

You can also pass roots directly:

```bash
python3 depwatch_audit.py --roots "$HOME/projects:$HOME/work"
```

### 2. Optional Discord notification
Set webhook in env (recommended):

```bash
export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/<id>/<token>"
```

Or pass at runtime:

```bash
python3 depwatch_audit.py --discord-webhook "https://discord.com/api/webhooks/<id>/<token>"
```

### 3. Run scan

```bash
python3 depwatch_audit.py --log-dir ./logs
```

## Cron example (weekly)
Run every Monday at 9:00 AM:

```cron
0 9 * * 1 /usr/bin/python3 /path/to/depwatch-audit/depwatch_audit.py --roots "$HOME/projects:$HOME/work" --log-dir /path/to/depwatch-audit/logs >> /path/to/depwatch-audit/logs/cron.log 2>&1
```

## Output
Each run creates:
- `dependency_scan_<timestamp>.txt`
- `dependency_scan_<timestamp>.json`

The JSON includes tool versions, command args, timing, and per-project results.

## Notes
- If `pip-audit` is missing, Python scans are marked as `Skipped`.
- If `npm` is missing, Node scans are marked as `Errors`.
