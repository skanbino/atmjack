"""Scan orchestration for atmjack."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any

from atmjack import scanner
from atmjack.models import Host

log = logging.getLogger(__name__)

DEFAULT_PORTS = "1-1000"

INTERESTING_PORTS = {
 22: "SSH open",
 80: "HTTP open",
 139: "NetBIOS open",
 443: "HTTPS open",
 445: "SMB open",
 1433: "MSSQL open",
 3306: "MySQL open",
 3389: "RDP open",
 5432: "PostgreSQL open",
 5900: "VNC open",
}

def _now() -> str:
 return datetime.now(timezone.utc).isoformat()

def _coerce_hosts(raw: Any) -> list[Host]:
 if raw is None: return []
 if isinstance(raw, dict): return list(raw.get("hosts", []))
 return list(raw)

def _host_access(host: Host) -> list[dict[str, Any]]:
 return [{"host": host.address, "port": port, "service": info.get("service"), "note": INTERESTING_PORTS[port]} for port, info in host.ports.items() if info.get("state") == "open" and port in INTERESTING_PORTS]

def build_report(hosts: list[Host]) -> dict[str, Any]:
 return {"hosts": [host.address for host in hosts], "access": [entry for host in hosts for entry in _host_access(host)]}

def _scan_call(target: str, ports: str, userlist: str | None, passlist: str | None, domain: str | None) -> Any:
 return scanner.scan(target, ports=ports, userlist=userlist, passlist=passlist, domain=domain)

def _stage(name: str) -> dict[str, Any]:
 return {"name": name, "status": "ok", "error": None}

def _stage_error(stage: dict[str, Any], exc: Exception) -> tuple[list, dict[str, Any]]:
 stage["status"] = "error"
 stage["error"] = str(exc)
 log.warning("%s failed: %s", stage["name"], exc)
 return [], stage

def _scan_stage(target: str, ports: str, userlist: str | None, passlist: str | None, domain: str | None, dry_run: bool) -> tuple[list[Host], dict[str, Any]]:
 stage = _stage("scanner")
 if dry_run: stage["status"] = "skipped"
 if dry_run: return [], stage
 try: return _coerce_hosts(_scan_call(target, ports, userlist, passlist, domain)), stage
 except Exception as exc: return _stage_error(stage, exc)

def _summarize(report: dict[str, Any]) -> str | None:
 from atmjack import llm
 fn = getattr(llm, "summarize", None) or getattr(llm, "summary", None) or getattr(llm, "analyze", None)
 if fn is None: return None
 try: return fn(report)
 except TypeError: return fn(report=report)

def _llm_error(stage: dict[str, Any], message: str) -> tuple[str | None, dict[str, Any]]:
 stage["status"] = "error"
 stage["error"] = message
 log.warning("llm failed: %s", message)
 return None, stage

def _llm_stage(report: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
 stage = _stage("llm")
 if not os.environ.get("OPENAI_API_KEY"): return _llm_error(stage, "OPENAI_API_KEY is not set")
 try: return _summarize(report), stage
 except Exception as exc: return _llm_error(stage, str(exc))

def run_scan(
 target: str,
 *,
 scan_id: str | None = None,
 ports: str = DEFAULT_PORTS,
 dry_run: bool = False,
 use_llm: bool = True,
 userlist: str | None = None,
 passlist: str | None = None,
 domain: str | None = None,
) -> dict[str, Any]:
 started = _now()
 hosts, scanner_stage = _scan_stage(target, ports, userlist, passlist, domain, dry_run)
 modules = [scanner_stage]
 report = build_report(hosts)
 summary = None
 if use_llm: summary, llm_stage = _llm_stage(report)
 if use_llm: modules.append(llm_stage)
 return {
 "scan_id": scan_id,
 "target": target,
 "started": started,
 "ended": _now(),
 "modules": modules,
 "findings": report["access"],
 "report": report,
 "summary": summary,
 }