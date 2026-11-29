from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from engine import _parse_ts, _to_str


SUSPICIOUS_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "mshta.exe",
    "wmiprvse.exe",
    "services.exe",
}
SUSPICIOUS_CHILDREN = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
}


def _basename(path: Any) -> str:
    s = _to_str(path).strip().replace("/", "\\")
    if not s:
        return ""
    return s.rsplit("\\", 1)[-1].lower()


def _get_field(event: Dict[str, Any], field: str) -> Any:
    if field in event:
        return event.get(field)
    ed = event.get("event_data") or {}
    if isinstance(ed, dict):
        if field in ed:
            return ed.get(field)
        fl = field.lower()
        for k, v in ed.items():
            if isinstance(k, str) and k.lower() == fl:
                return v
    fl = field.lower()
    for k, v in event.items():
        if isinstance(k, str) and k.lower() == fl:
            return v
    return ""


def hunt_rare_processes(events: Iterable[Dict[str, Any]], max_count: int = 2) -> List[Dict[str, Any]]:
    counts: Counter[str] = Counter()
    samples: Dict[str, Dict[str, Any]] = {}
    for ev in events:
        if ev.get("event_id") != 4688:
            continue
        proc = _to_str(_get_field(ev, "NewProcessName")).strip()
        if not proc:
            continue
        key = proc.lower()
        counts[key] += 1
        if key not in samples:
            samples[key] = {
                "process_path": proc,
                "user": _to_str(_get_field(ev, "SubjectUserName")) or _to_str(_get_field(ev, "TargetUserName")),
                "command_line": _to_str(_get_field(ev, "CommandLine")),
            }
    results = []
    for key, count in counts.items():
        if count <= max_count:
            s = samples.get(key, {})
            results.append(
                {
                    "process_path": s.get("process_path", key),
                    "execution_count": count,
                    "user": s.get("user", ""),
                    "sample_command_line": s.get("command_line", ""),
                }
            )
    results.sort(key=lambda r: (r["execution_count"], r["process_path"].lower()))
    return results


def hunt_suspicious_parent_child(events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen: set[Tuple[str, str, str, str]] = set()
    for ev in events:
        if ev.get("event_id") != 4688:
            continue
        parent = _to_str(_get_field(ev, "ParentProcessName"))
        child = _to_str(_get_field(ev, "NewProcessName"))
        parent_base = _basename(parent)
        child_base = _basename(child)
        if parent_base in SUSPICIOUS_PARENTS and child_base in SUSPICIOUS_CHILDREN:
            key = (
                _to_str(ev.get("timestamp")),
                parent.lower(),
                child.lower(),
                _to_str(_get_field(ev, "CommandLine")).lower(),
            )
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "timestamp": _to_str(ev.get("timestamp")),
                    "user": _to_str(_get_field(ev, "SubjectUserName")) or _to_str(_get_field(ev, "TargetUserName")),
                    "parent_process": parent,
                    "child_process": child,
                    "command_line": _to_str(_get_field(ev, "CommandLine")),
                }
            )
    findings.sort(key=lambda r: r.get("timestamp", ""))
    return findings


def hunt_logon_outliers(events: Iterable[Dict[str, Any]], max_count: int = 2) -> List[Dict[str, Any]]:
    counts: Counter[Tuple[str, str, str]] = Counter()
    for ev in events:
        if ev.get("event_id") != 4624:
            continue
        lt = _to_str(_get_field(ev, "LogonType")).strip()
        if lt not in {"3", "10"}:
            continue
        user = _to_str(_get_field(ev, "TargetUserName")).strip()
        ip = _to_str(_get_field(ev, "IpAddress")).strip()
        if not user:
            continue
        counts[(user.lower(), lt, ip.lower())] += 1

    results = []
    for (user_l, lt, ip_l), count in counts.items():
        if count <= max_count:
            # recover original-ish casing from first match? simple: use lowered/title as stored
            results.append(
                {
                    "target_user": user_l,
                    "logon_type": lt,
                    "ip_address": ip_l if ip_l else "-",
                    "count": count,
                }
            )
    results.sort(key=lambda r: (r["count"], r["target_user"], r["logon_type"]))
    return results


TIMELINE_EVENT_IDS = {4624, 4625, 4672, 4688, 4698}


def build_user_timeline(events: Iterable[Dict[str, Any]], username: str) -> List[Dict[str, Any]]:
    uname = username.lower().strip()
    if not uname:
        return []
    timeline: List[Dict[str, Any]] = []
    for ev in events:
        eid = ev.get("event_id")
        if eid not in TIMELINE_EVENT_IDS:
            continue
        target = _to_str(_get_field(ev, "TargetUserName")).lower()
        subject = _to_str(_get_field(ev, "SubjectUserName")).lower()
        if uname not in {target, subject}:
            continue
        ts = _to_str(ev.get("timestamp"))
        action, detail, source = _timeline_action(ev)
        timeline.append(
            {
                "timestamp": ts,
                "event_id": eid,
                "action": action,
                "source": source,
                "details": detail,
                "_dt": _parse_ts(ts),
            }
        )
    timeline.sort(key=lambda r: (r["_dt"] or datetime.min.replace(tzinfo=timezone.utc), r["event_id"]))
    for item in timeline:
        item.pop("_dt", None)
    return timeline


def _timeline_action(ev: Dict[str, Any]) -> Tuple[str, str, str]:
    eid = ev.get("event_id")
    ed = ev.get("event_data") or {}
    if eid == 4624:
        lt = _to_str(_get_field(ev, "LogonType"))
        ip = _to_str(_get_field(ev, "IpAddress"))
        ws = _to_str(_get_field(ev, "WorkstationName"))
        action = "Logon"
        if lt == "10":
            action = "RDP Logon"
        elif lt == "3":
            action = "Network Logon"
        return action, f"LogonType={lt} Workstation={ws}", ip or "-"
    if eid == 4625:
        lt = _to_str(_get_field(ev, "LogonType"))
        ip = _to_str(_get_field(ev, "IpAddress"))
        status = _to_str(_get_field(ev, "Status"))
        return "Failed Logon", f"LogonType={lt} Status={status}", ip or "-"
    if eid == 4672:
        privs = _to_str(_get_field(ev, "PrivilegeList"))
        priv_short = ", ".join([p.strip() for p in privs.split() if p.strip()][:4])
        return "Special Privileges Assigned", priv_short or "Privileged logon", "-"
    if eid == 4688:
        proc = _to_str(_get_field(ev, "NewProcessName"))
        cmd = _to_str(_get_field(ev, "CommandLine"))
        return "Process Creation", cmd or proc, proc or "-"
    if eid == 4698:
        task = _to_str(_get_field(ev, "TaskName"))
        content = _to_str(_get_field(ev, "TaskContent"))
        short = content[:120] + ("..." if len(content) > 120 else "")
        return "Scheduled Task Created", f"{task} {short}".strip(), task or "-"
    return "Event", str(ed)[:120], "-"
