"""Engine: load events, run rules, correlate alerts into incidents."""
from __future__ import annotations

import json
from collections import OrderedDict
from pathlib import Path
from typing import Any

from .models import Alert, Event
from .rules import RULES

SEVERITY_WEIGHT = {"low": 1, "medium": 3, "high": 5, "critical": 8}
DEFAULT_CONFIG: dict[str, Any] = {"trusted_domains": [], "baselines": {}}


def load_config(path: str | None) -> dict[str, Any]:
    config = dict(DEFAULT_CONFIG)
    if path:
        config.update(json.loads(Path(path).read_text(encoding="utf-8")))
    return config


def load_events(path: str) -> list[Event]:
    events: list[Event] = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(Event.from_dict(json.loads(line)))
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"{path}, line {number}: {exc}") from exc
    return events


def run_rules(events: list[Event], config: dict[str, Any] | None = None) -> list[Alert]:
    """Run every rule on every event, keeping per-session history in order."""
    config = config or DEFAULT_CONFIG
    sessions: "OrderedDict[str, list[Event]]" = OrderedDict()
    alerts: list[Alert] = []
    for event in events:
        history = sessions.setdefault(event.session_id, [])
        for rule in RULES:
            result = rule.check(event, history, config)
            if result:
                evidence, reason = result
                alerts.append(
                    Alert(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        session_id=event.session_id,
                        agent_id=event.agent_id,
                        timestamp=event.timestamp,
                        evidence=evidence,
                        reason=reason,
                        next_step=rule.next_step,
                        atlas=list(rule.atlas),
                        owasp=list(rule.owasp),
                    )
                )
        history.append(event)
    return alerts


def build_incidents(alerts: list[Alert]) -> list[dict[str, Any]]:
    """Group alerts by session into incidents and score the chain, not single events."""
    by_session: "OrderedDict[str, list[Alert]]" = OrderedDict()
    for alert in alerts:
        by_session.setdefault(alert.session_id, []).append(alert)

    incidents = []
    for session_id, group in by_session.items():
        ids = {a.rule_id for a in group}
        score = sum(SEVERITY_WEIGHT[a.severity] for a in group)
        chain = "AW-001" in ids and bool(ids & {"AW-002", "AW-003", "AW-004"})
        if chain:
            score += 5  # injection followed by a sensitive or outbound action
        priority = (
            "critical" if score >= 12 else "high" if score >= 8 else "medium" if score >= 3 else "low"
        )
        incidents.append(
            {
                "session_id": session_id,
                "agent_id": group[0].agent_id,
                "priority": priority,
                "score": score,
                "chain_detected": chain,
                "rules": sorted(ids),
                "alerts": [a.to_dict() for a in group],
            }
        )
    return sorted(incidents, key=lambda i: i["score"], reverse=True)
