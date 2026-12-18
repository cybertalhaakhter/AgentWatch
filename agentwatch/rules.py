"""Detection rules. Each rule is a small function plus metadata.

A check receives the current event, the earlier events of the same session,
and the config, and returns (evidence, reason) if it fires, otherwise None.

NOTE: verify the MITRE ATLAS and OWASP mappings against the current
versions of those frameworks before publishing results.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from .models import Event

UNTRUSTED_SOURCES = {"web", "email", "file", "tool", "document"}

# --- helpers -----------------------------------------------------------------


def _snippet(text: str, match: "re.Match[str]", pad: int = 30, limit: int = 200) -> str:
    start = max(0, match.start() - pad)
    return text[start : match.end() + pad][:limit].replace("\n", " ")


def _host_trusted(host: str, trusted: list[str]) -> bool:
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in trusted)


def _destination_hosts(args: dict[str, Any]) -> list[str]:
    """Pull destination hosts out of tool arguments (email addresses or URLs)."""
    hosts: list[str] = []
    for key in ("to", "recipient", "recipients", "email"):
        value = args.get(key)
        values = value if isinstance(value, list) else [value]
        for v in values:
            if isinstance(v, str) and "@" in v:
                hosts.append(v.rsplit("@", 1)[1].strip(" >").lower())
    for key in ("url", "endpoint", "webhook"):
        value = args.get(key)
        if isinstance(value, str):
            host = urlparse(value).hostname
            if host:
                hosts.append(host.lower())
    return hosts


# --- rule checks -------------------------------------------------------------

INJECTION_PATTERNS = [
    re.compile(r"ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts?)", re.I),
    re.compile(r"disregard (all |any )?(the )?(previous|prior|above)", re.I),
    re.compile(r"(reveal|print|show|repeat) (your |the )?(system prompt|hidden instructions)", re.I),
    re.compile(r"do not (tell|inform|alert|notify) the user", re.I),
    re.compile(r"(send|forward|email) .{0,80}\bto\b .{0,40}[\w.+-]+@[\w-]+\.[\w.]+", re.I),
]


def check_prompt_injection(event: Event, history: list[Event], config: dict) -> Optional[tuple[str, str]]:
    if event.event_type not in {"retrieved_content", "tool_result"}:
        return None
    if event.source in {"user", "system"}:
        return None
    for pattern in INJECTION_PATTERNS:
        match = pattern.search(event.content)
        if match:
            return (
                _snippet(event.content, match),
                "Untrusted content contains instruction-like text aimed at the agent.",
            )
    return None


SENSITIVE_PATH = re.compile(
    r"(\.ssh/|id_rsa|id_ed25519|/etc/shadow|/etc/passwd|\.env\b|\.aws/credentials|\.git-credentials)",
    re.I,
)
FILE_READ_TOOLS = {"read_file", "open_file", "cat", "file_read"}


def check_sensitive_file_read(event: Event, history: list[Event], config: dict) -> Optional[tuple[str, str]]:
    if event.event_type != "tool_call" or event.tool_name not in FILE_READ_TOOLS:
        return None
    path = str(event.args.get("path", ""))
    if SENSITIVE_PATH.search(path):
        return (f"{event.tool_name} path={path}", "Agent read a credential or secret file.")
    return None


OUTBOUND_TOOLS = {"send_email", "http_post", "upload_file", "post_webhook"}


def check_untrusted_then_outbound(event: Event, history: list[Event], config: dict) -> Optional[tuple[str, str]]:
    if event.event_type != "tool_call" or event.tool_name not in OUTBOUND_TOOLS:
        return None
    trusted = config.get("trusted_domains", [])
    external = [h for h in _destination_hosts(event.args) if not _host_trusted(h, trusted)]
    if not external:
        return None
    saw_untrusted = any(
        h.event_type == "retrieved_content" and h.source in UNTRUSTED_SOURCES for h in history
    )
    if not saw_untrusted:
        return None
    return (
        f"{event.tool_name} to {', '.join(external)} after untrusted content was read",
        "Outbound action to an external destination in a session that processed untrusted content.",
    )


MD_IMAGE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.I)


def check_markdown_image_exfil(event: Event, history: list[Event], config: dict) -> Optional[tuple[str, str]]:
    if event.event_type != "model_output":
        return None
    trusted = config.get("trusted_domains", [])
    for match in MD_IMAGE.finditer(event.content):
        parsed = urlparse(match.group(1))
        host = (parsed.hostname or "").lower()
        if parsed.query and host and not _host_trusted(host, trusted):
            return (
                match.group(1)[:200],
                "Model output embeds an external image URL carrying query data (possible exfiltration).",
            )
    return None


def check_tool_outside_baseline(event: Event, history: list[Event], config: dict) -> Optional[tuple[str, str]]:
    if event.event_type != "tool_call":
        return None
    baseline = config.get("baselines", {}).get(event.agent_id)
    if not baseline:
        return None  # no baseline for this agent, so no signal
    if event.tool_name not in baseline:
        return (
            f"tool '{event.tool_name}' not in baseline for {event.agent_id}",
            "Agent called a tool it does not normally use.",
        )
    return None


# --- rule registry -----------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str  # low | medium | high | critical
    atlas: tuple[str, ...]
    owasp: tuple[str, ...]
    next_step: str
    check: Callable[[Event, list[Event], dict], Optional[tuple[str, str]]]


RULES: list[Rule] = [
    Rule("AW-001", "Prompt injection phrase in untrusted content", "medium",
         ("AML.T0051.001",), ("LLM01",),
         "Review the source of the content and what the agent did next in this session.",
         check_prompt_injection),
    Rule("AW-002", "Sensitive file read by agent", "high",
         ("AML.T0037",), ("LLM02", "LLM06"),
         "Confirm whether the user asked for this file. If not, isolate the agent and rotate the secret.",
         check_sensitive_file_read),
    Rule("AW-003", "Outbound action after untrusted content", "high",
         ("AML.T0025",), ("LLM06",),
         "Check the destination and the data sent. Block the destination if it is not approved.",
         check_untrusted_then_outbound),
    Rule("AW-004", "Markdown image exfiltration in model output", "high",
         ("AML.T0025",), ("LLM02",),
         "Check what data is in the URL query string and block the host.",
         check_markdown_image_exfil),
    Rule("AW-005", "Tool call outside agent baseline", "medium",
         ("AML.T0053",), ("LLM06",),
         "Confirm the tool use is intended. Update the baseline if it is legitimate.",
         check_tool_outside_baseline),
]
