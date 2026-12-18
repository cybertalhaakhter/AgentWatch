"""Data models: the normalized event schema and the alert format."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

REQUIRED_FIELDS = ("timestamp", "session_id", "agent_id", "event_type")
EVENT_TYPES = {
    "user_prompt",
    "retrieved_content",
    "tool_call",
    "tool_result",
    "model_output",
}


@dataclass
class Event:
    """One normalized agent event (one line of a JSONL log)."""

    timestamp: str
    session_id: str
    agent_id: str
    event_type: str
    source: str = ""        # where content came from: user, system, web, email, file, tool
    tool_name: str = ""     # for tool_call / tool_result
    args: dict[str, Any] = field(default_factory=dict)
    content: str = ""       # text of the prompt, retrieved content, result or output

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Event":
        missing = [f for f in REQUIRED_FIELDS if f not in data]
        if missing:
            raise ValueError(f"missing required field(s): {', '.join(missing)}")
        if data["event_type"] not in EVENT_TYPES:
            raise ValueError(
                f"unknown event_type '{data['event_type']}', "
                f"expected one of {sorted(EVENT_TYPES)}"
            )
        args = data.get("args") or {}
        if not isinstance(args, dict):
            raise ValueError("'args' must be a JSON object")
        return cls(
            timestamp=str(data["timestamp"]),
            session_id=str(data["session_id"]),
            agent_id=str(data["agent_id"]),
            event_type=str(data["event_type"]),
            source=str(data.get("source") or ""),
            tool_name=str(data.get("tool_name") or ""),
            args=args,
            content=str(data.get("content") or ""),
        )


@dataclass
class Alert:
    """A detection produced by one rule on one event."""

    rule_id: str
    title: str
    severity: str
    session_id: str
    agent_id: str
    timestamp: str
    evidence: str
    reason: str
    next_step: str
    atlas: list[str]
    owasp: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
