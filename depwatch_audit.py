#!/usr/bin/env python3
import argparse
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests

EXCLUDE_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}


@dataclass
class CmdResult:
    argv: list[str]
    cwd: str
    started_at: str
    ended_at: str
    exit_code: int
    stdout: str
    stderr: str


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_cmd(argv: list[str], cwd: Path) -> CmdResult:
    started = now_iso()
    proc = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True)
    ended = now_iso()
    return CmdResult(
        argv=argv,
        cwd=str(cwd),
        started_at=started,
        ended_at=ended,
        exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def tool_version(tool: str) -> dict[str, str]:
    path = shutil.which(tool)
    if not path:
        return {"tool": tool, "path": "", "version": "missing"}
    try:
        out = subprocess.check_output([tool, "--version"], text=True, stderr=subprocess.STDOUT).strip()
    except Exception as exc:
        out = f"error: {exc}"
    return {"tool": tool, "path": path, "version": out}


def discover_projects(root: Path, max_depth: int) -> list[dict[str, Any]]:
    projects: list[dict[str, Any]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        rel = d.relative_to(root)
        if len(rel.parts) > max_depth:
            dirnames[:] = []
            continue

        dirnames[:] = [x for x in dirnames if x not in EXCLUDE_DIRS]

        manifest: dict[str, Any] = {"path": str(d), "python": [], "node": False}
        if "requirements.txt" in filenames:
            manifest["python"].append("requirements.txt")
        if "pyproject.toml" in filenames:
            manifest["python"].append("pyproject.toml")
        if "package.json" in filenames:
            manifest["node"] = True

        if manifest["python"] or manifest["node"]:
            projects.append(manifest)
    return projects


def parse_pip_audit_count(stdout: str) -> int | None:
    try:
        data = json.loads(stdout)
    except Exception:
        return None
    total = 0
    for dep in data.get("dependencies", []):
        total += len(dep.get("vulns", []))
    return total


def parse_npm_audit_count(stdout: str) -> int | None:
    try:
        data = json.loads(stdout)
    except Exception:
        return None
    meta = data.get("metadata", {}).get("vulnerabilities", {})
    if isinstance(meta, dict):
        return sum(v for v in meta.values() if isinstance(v, int))
    return None


def send_discord(message: str, webhook_url: str) -> bool:
    if not webhook_url:
        return False
    chunks = [message[i : i + 1900] for i in range(0, len(message), 1900)] or [""]
    try:
        for chunk in chunks:
            resp = requests.post(webhook_url, json={"content": chunk}, timeout=15)
            resp.raise_for_status()
        print("Discord notification sent.")
        return True
    except Exception as exc:
        print(f"Discord notification failed: {exc}")
        return False


def get_scan_roots(raw_roots: str | None) -> list[Path]:
    roots_value = raw_roots or os.environ.get("DEPENDENCY_SCAN_ROOTS", "")
    if roots_value.strip():
        roots = [Path(x).expanduser() for x in roots_value.split(":") if x.strip()]
    else:
        roots = [Path("./projects").resolve()]
    return [r for r in roots if r.exists() and r.is_dir()]


def get_pip_audit_cmd() -> str | None:
    env_bin = os.environ.get("PIP_AUDIT_BIN", "").strip()
    if env_bin:
        p = Path(env_bin).expanduser()
        if p.exists():
            return str(p)
    if shutil.which("pip-audit"):
        return "pip-audit"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Dependency vulnerability scanner for Python and Node projects")
    parser.add_argument("--roots", help="Colon-separated list of root folders to scan")
    parser.add_argument("--log-dir", default=os.environ.get("DEPENDENCY_SCAN_LOG_DIR", "./logs"))
    parser.add_argument("--max-depth", type=int, default=int(os.environ.get("DEPENDENCY_SCAN_MAX_DEPTH", "4")))
    parser.add_argument("--discord-webhook", default=os.environ.get("DISCORD_WEBHOOK_URL", ""))
    args = parser.parse_args()

    log_root = Path(args.log_dir).expanduser().resolve()
    log_root.mkdir(parents=True, exist_ok=True)

    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    json_log = log_root / f"dependency_scan_{run_id}.json"
    text_log = log_root / f"dependency_scan_{run_id}.txt"

    pip_audit_cmd = get_pip_audit_cmd()
    tools = [tool_version("python3"), tool_version("pip-audit"), tool_version("npm")]
    scan_roots = get_scan_roots(args.roots)

    projects: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for root in scan_roots:
        for proj in discover_projects(root, args.max_depth):
            p = proj["path"]
            if p not in seen_paths:
                seen_paths.add(p)
                projects.append(proj)

    entries: list[dict[str, Any]] = []
    summary = {
        "projects_found": len(projects),
        "python_scans": 0,
        "node_scans": 0,
        "python_vulns": 0,
        "node_vulns": 0,
        "errors": 0,
        "skipped": 0,
    }

    for proj in projects:
        p = Path(proj["path"])

        if proj["python"]:
            summary["python_scans"] += 1
            if pip_audit_cmd:
                if "requirements.txt" in proj["python"]:
                    argv = [pip_audit_cmd, "-r", "requirements.txt", "--format", "json"]
                else:
                    argv = [pip_audit_cmd, "--format", "json"]
                res = run_cmd(argv, p)
                count = parse_pip_audit_count(res.stdout)
                if count is not None:
                    summary["python_vulns"] += count
                if res.exit_code not in (0, 1):
                    summary["errors"] += 1
                entries.append({"type": "python", "project": str(p), "count": count, "result": res.__dict__})
            else:
                summary["skipped"] += 1
                entries.append(
                    {
                        "type": "python",
                        "project": str(p),
                        "count": None,
                        "result": {
                            "argv": ["pip-audit", "--format", "json"],
                            "cwd": str(p),
                            "started_at": now_iso(),
                            "ended_at": now_iso(),
                            "exit_code": 127,
                            "stdout": "",
                            "stderr": "pip-audit not installed (scan skipped)",
                        },
                    }
                )

        if proj["node"]:
            summary["node_scans"] += 1
            if shutil.which("npm"):
                res = run_cmd(["npm", "audit", "--json", "--omit=dev"], p)
                count = parse_npm_audit_count(res.stdout)
                if count is not None:
                    summary["node_vulns"] += count
                if res.exit_code not in (0, 1):
                    summary["errors"] += 1
                entries.append({"type": "node", "project": str(p), "count": count, "result": res.__dict__})
            else:
                summary["errors"] += 1
                entries.append(
                    {
                        "type": "node",
                        "project": str(p),
                        "count": None,
                        "result": {
                            "argv": ["npm", "audit", "--json", "--omit=dev"],
                            "cwd": str(p),
                            "started_at": now_iso(),
                            "ended_at": now_iso(),
                            "exit_code": 127,
                            "stdout": "",
                            "stderr": "npm not installed",
                        },
                    }
                )

    payload = {
        "run_id": run_id,
        "started_at": now_iso(),
        "scan_roots": [str(r) for r in scan_roots],
        "tools": tools,
        "summary": summary,
        "entries": entries,
    }

    json_log.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = [
        f"Dependency Scan: {run_id}",
        "Scan roots: " + ", ".join(str(r) for r in scan_roots),
        f"Projects found: {summary['projects_found']}",
        f"Python scans: {summary['python_scans']} | Python vulns: {summary['python_vulns']}",
        f"Node scans: {summary['node_scans']} | Node vulns: {summary['node_vulns']}",
        f"Errors: {summary['errors']}",
        f"Skipped: {summary['skipped']}",
        f"JSON log: {json_log}",
        "",
    ]

    for e in entries:
        lines.append(f"[{e['type']}] {e['project']} | count={e['count']} | exit={e['result']['exit_code']}")

    out = "\n".join(lines)
    text_log.write_text(out + "\n", encoding="utf-8")
    print(out)

    msg = (
        "*Weekly Dependency Vulnerability Scan*\n"
        f"Projects: {summary['projects_found']}\n"
        f"Python vulns: {summary['python_vulns']}\n"
        f"Node vulns: {summary['node_vulns']}\n"
        f"Errors: {summary['errors']}\n"
        f"Skipped: {summary['skipped']}\n"
        f"Run: `{run_id}`"
    )
    send_discord(msg, args.discord_webhook)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
