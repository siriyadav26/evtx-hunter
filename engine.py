from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional

import yaml


def _to_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy for a string."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")


def _is_mostly_printable(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return printable / max(len(text), 1) >= 0.85


def decode_powershell_payload(command_line: str) -> Optional[str]:
    """Extract and decode a Base64 payload from a command line.

    Handles -enc/-encodedcommand and standalone Base64 strings (20+ chars).
    Tries UTF-16LE first, then UTF-8.
    """
    if not command_line:
        return None
    candidates: List[str] = []
    # Prefer payload after -enc/-encodedcommand
    enc_match = re.search(
        r"(?i)(?:-|/)(?:enc(?:odedcommand)?|ec)\s+['\"]?([A-Za-z0-9+/]{20,}={0,2})",
        command_line,
    )
    if enc_match:
        candidates.append(enc_match.group(1))
    for m in _B64_TOKEN_RE.finditer(command_line):
        token = m.group(1)
        if token not in candidates:
            candidates.append(token)

    for token in candidates:
        try:
            raw = base64.b64decode(token, validate=False)
        except (binascii.Error, ValueError):
            continue
        for enc in ("utf-16-le", "utf-8", "latin-1"):
            try:
                decoded = raw.decode(enc, errors="ignore").replace("\x00", "").strip()
            except Exception:
                continue
            if decoded and _is_mostly_printable(decoded):
                # Avoid returning garbage; require some alnum/common chars
                if any(c.isalnum() for c in decoded):
                    return " ".join(decoded.split())
    return None


def _parse_ts(ts: Any) -> Optional[datetime]:
    if ts is None:
        return None
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    s = str(ts).strip()
    if not s:
        return None
    # Windows EVTX timestamps often end with Z or have fractional seconds
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        # Fallback: try common formats
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _match_modifier(field_value: Any, modifier: str, expected: Any) -> bool:
    """Case-insensitive matching for supported modifiers."""
    val = _to_str(field_value).lower()
    if modifier in {"equals", "eq"}:
        items = expected if isinstance(expected, list) else [expected]
        return any(val == _to_str(item).lower() for item in items)
    if modifier == "contains":
        items = expected if isinstance(expected, list) else [expected]
        return any(_to_str(item).lower() in val for item in items)
    if modifier == "endswith":
        items = expected if isinstance(expected, list) else [expected]
        return any(val.endswith(_to_str(item).lower()) for item in items)
    if modifier == "startswith":
        items = expected if isinstance(expected, list) else [expected]
        return any(val.startswith(_to_str(item).lower()) for item in items)
    return False


@dataclass
class Rule:
    raw: Dict[str, Any]

    @property
    def id(self) -> str:
        return str(self.raw.get("id", "unknown"))

    @property
    def title(self) -> str:
        return str(self.raw.get("title", self.id))

    @property
    def severity(self) -> str:
        return str(self.raw.get("severity", "medium")).lower()

    @property
    def tactic(self) -> str:
        return str(self.raw.get("tactic", ""))

    @property
    def technique(self) -> str:
        return str(self.raw.get("technique", ""))

    @property
    def event_id(self) -> Optional[int]:
        eid = self.raw.get("event_id")
        return int(eid) if eid is not None else None

    @property
    def detection(self) -> Dict[str, Any]:
        d = self.raw.get("detection", {})
        return d if isinstance(d, dict) else {}

    @property
    def aggregation(self) -> Optional[Dict[str, Any]]:
        a = self.raw.get("aggregation")
        return a if isinstance(a, dict) else None


class DetectionEngine:
    def __init__(self, rules_dir: str | Path = "rules", allowlist_path: str | Path | None = "allowlist.yml"):
        self.rules_dir = Path(rules_dir)
        self.allowlist_path = Path(allowlist_path) if allowlist_path else None
        self.rules: List[Rule] = self._load_rules()
        self.allowlist: Dict[str, Any] = self._load_allowlist()
        self._windows: Dict[tuple, Deque[datetime]] = defaultdict(deque)

    def _load_rules(self) -> List[Rule]:
        rules: List[Rule] = []
        if not self.rules_dir.exists():
            return rules
        for path in sorted(self.rules_dir.glob("*.yml")) + sorted(self.rules_dir.glob("*.yaml")):
            try:
                with path.open("r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                if isinstance(data, dict) and data.get("id"):
                    rules.append(Rule(data))
            except Exception:
                continue
        # de-dupe by path order may produce duplicates if both yml/yaml; keep first
        seen = set()
        uniq: List[Rule] = []
        for r in rules:
            if r.id in seen:
                continue
            seen.add(r.id)
            uniq.append(r)
        return uniq

    def _load_allowlist(self) -> Dict[str, Any]:
        if not self.allowlist_path or not self.allowlist_path.exists():
            return {}
        try:
            with self.allowlist_path.open("r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            if isinstance(data, dict):
                return data.get("suppress", data) or {}
        except Exception:
            return {}
        return {}

    def _get_field(self, event: Dict[str, Any], field: str) -> Any:
        if field in event:
            return event.get(field)
        ed = event.get("event_data") or {}
        if isinstance(ed, dict) and field in ed:
            return ed.get(field)
        # case-insensitive fallback
        field_l = field.lower()
        for k, v in event.items():
            if isinstance(k, str) and k.lower() == field_l:
                return v
        if isinstance(ed, dict):
            for k, v in ed.items():
                if isinstance(k, str) and k.lower() == field_l:
                    return v
        return ""

    def _match_condition(self, event: Dict[str, Any], cond: Dict[str, Any]) -> bool:
        field = cond.get("field")
        if not field:
            return False
        value = self._get_field(event, field)
        # condition may have multiple modifiers; all present modifiers must match
        modifiers = [m for m in ("equals", "eq", "contains", "endswith", "startswith") if m in cond]
        if not modifiers:
            return False
        return all(_match_modifier(value, m, cond[m]) for m in modifiers)

    def _match_block(self, event: Dict[str, Any], detection: Dict[str, Any]) -> bool:
        # Support all_of / any_of / exclude. If none present, treat detection keys as implicit all_of conditions? 
        # Our rules use explicit blocks.
        if "all_of" in detection:
            conds = detection.get("all_of") or []
            if not all(self._match_condition(event, c) for c in conds if isinstance(c, dict)):
                return False
        if "any_of" in detection:
            conds = detection.get("any_of") or []
            if not any(self._match_condition(event, c) for c in conds if isinstance(c, dict)):
                return False
        if "exclude" in detection:
            conds = detection.get("exclude") or []
            if any(self._match_condition(event, c) for c in conds if isinstance(c, dict)):
                return False
        # If detection has no all_of/any_of/exclude, no match
        if not any(k in detection for k in ("all_of", "any_of", "exclude")):
            return False
        return True

    def is_suppressed(self, event: Dict[str, Any]) -> bool:
        if not self.allowlist:
            return False
        for field, spec in self.allowlist.items():
            if not isinstance(spec, dict):
                continue
            value = self._get_field(event, field)
            for mod, expected in spec.items():
                if mod in {"equals", "eq", "contains", "endswith", "startswith"}:
                    if _match_modifier(value, mod, expected):
                        return True
        return False

    def _format_template(self, template: str, event: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> str:
        if not template:
            return ""
        ctx: Dict[str, Any] = {}
        ed = event.get("event_data") or {}
        if isinstance(ed, dict):
            ctx.update(ed)
        ctx.update(event)
        if extra:
            ctx.update(extra)

        class _Safe(dict):
            def __missing__(self, key):
                return "{" + key + "}"

        try:
            return str(template).format_map(_Safe({k: _to_str(v) for k, v in ctx.items()}))
        except Exception:
            return template

    def _build_alert(self, rule: Rule, event: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        ed = event.get("event_data") or {}
        user_field = rule.raw.get("user_field", "")
        user = _to_str(self._get_field(event, user_field)) if user_field else ""
        if not user:
            # common fallbacks
            for f in ("TargetUserName", "SubjectUserName", "User", "user"):
                user = _to_str(self._get_field(event, f))
                if user:
                    break
        detail = self._format_template(str(rule.raw.get("detail", "")), event, extra)
        summary = self._format_template(str(rule.raw.get("summary", rule.title)), event, extra)
        alert = {
            "rule_id": rule.id,
            "title": rule.title,
            "severity": rule.severity,
            "tactic": rule.tactic,
            "technique": rule.technique,
            "timestamp": _to_str(event.get("timestamp")),
            "event_id": event.get("event_id"),
            "computer": _to_str(event.get("computer")),
            "user": user,
            "detail": detail,
            "summary": summary,
        }
        return self._enrich_4688_alert(alert, event)

    def _enrich_4688_alert(self, alert: Dict[str, Any], event: Dict[str, Any]) -> Dict[str, Any]:
        """Append decoded Base64 payload to 4688 alert details when present."""
        if event.get("event_id") != 4688:
            return alert
        cmd = _to_str(self._get_field(event, "CommandLine"))
        decoded = decode_powershell_payload(cmd)
        if decoded:
            detail = _to_str(alert.get("detail", ""))
            suffix = f"| Decoded: {decoded}"
            if suffix not in detail:
                alert["detail"] = f"{detail} {suffix}".strip() if detail else suffix
        return alert

    def _check_aggregation(self, rule: Rule, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        agg = rule.aggregation
        if not agg:
            return None
        if agg.get("type") != "sliding_window":
            return None
        window_seconds = int(agg.get("window_seconds", 60))
        threshold = int(agg.get("threshold", 5))
        group_by = str(agg.get("group_by", "TargetUserName"))
        ts = _parse_ts(event.get("timestamp"))
        if ts is None:
            return None
        group_val = _to_str(self._get_field(event, group_by))
        key = (rule.id, group_val.lower())
        dq = self._windows[key]
        dq.append(ts)
        cutoff = ts.timestamp() - window_seconds
        while dq and dq[0].timestamp() < cutoff:
            dq.popleft()
        if len(dq) >= threshold:
            # Alert on threshold hit; clear to avoid repeated alerts for same burst
            count = len(dq)
            dq.clear()
            return self._build_alert(rule, event, extra={"count": count, "window_seconds": window_seconds})
        return None

    def _entropy_alert(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if event.get("event_id") != 4688:
            return None
        cmd = _to_str(self._get_field(event, "CommandLine"))
        if len(cmd) <= 60:
            return None
        ent = shannon_entropy(cmd)
        if ent <= 4.5:
            return None
        rule = Rule(
            {
                "id": "RULE-4688-ENTROPY",
                "title": "High-Entropy Obfuscated Command",
                "severity": "high",
                "tactic": "Defense Evasion",
                "technique": "T1027",
                "event_id": 4688,
                "user_field": "SubjectUserName",
                "summary": "High-entropy command line detected",
                "detail": f"Entropy={ent:.2f} CommandLine={{CommandLine}}",
            }
        )
        return self._build_alert(rule, event)

    def evaluate_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        if self.is_suppressed(event):
            return []
        alerts: List[Dict[str, Any]] = []
        seen_entropy = False
        for rule in self.rules:
            if rule.event_id is not None and event.get("event_id") != rule.event_id:
                continue
            if not self._match_block(event, rule.detection):
                continue
            if rule.aggregation:
                alert = self._check_aggregation(rule, event)
                if alert:
                    alerts.append(alert)
            else:
                alerts.append(self._build_alert(rule, event))
        # Heuristic entropy detection for 4688
        ent_alert = self._entropy_alert(event)
        if ent_alert:
            # Avoid duplicate entropy alert if a rule already produced one with same id
            if not any(a.get("rule_id") == "RULE-4688-ENTROPY" for a in alerts):
                alerts.append(ent_alert)
        return alerts

    def scan(self, events: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
        alerts: List[Dict[str, Any]] = []
        total = 0
        suppressed = 0
        event_id_counts: Dict[int, int] = defaultdict(int)
        for event in events:
            total += 1
            eid = event.get("event_id")
            if isinstance(eid, int):
                event_id_counts[eid] += 1
            if self.is_suppressed(event):
                suppressed += 1
                continue
            # evaluate rules directly (suppression already counted)
            for rule in self.rules:
                if rule.event_id is not None and event.get("event_id") != rule.event_id:
                    continue
                if not self._match_block(event, rule.detection):
                    continue
                if rule.aggregation:
                    alert = self._check_aggregation(rule, event)
                    if alert:
                        alerts.append(alert)
                else:
                    alerts.append(self._build_alert(rule, event))
            ent_alert = self._entropy_alert(event)
            if ent_alert and not any(a.get("rule_id") == "RULE-4688-ENTROPY" for a in alerts[-5:]):
                # simple dedupe in recent tail for same event pass; full dedupe not necessary as one event
                if not any(a.get("rule_id") == "RULE-4688-ENTROPY" and a.get("timestamp") == ent_alert.get("timestamp") and a.get("detail") == ent_alert.get("detail") for a in alerts):
                    alerts.append(ent_alert)
        return {
            "alerts": alerts,
            "total_events": total,
            "suppressed_events": suppressed,
            "event_id_counts": dict(event_id_counts),
        }
