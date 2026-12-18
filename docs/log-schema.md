# AgentWatch log schema (v0.1)

AgentWatch reads **JSONL**: one JSON object per line, one line per agent event.

| Field | Required | Description |
|---|---|---|
| `timestamp` | yes | ISO 8601 time of the event |
| `session_id` | yes | Groups events from one agent run or conversation |
| `agent_id` | yes | Which agent produced the event |
| `event_type` | yes | `user_prompt`, `retrieved_content`, `tool_call`, `tool_result` or `model_output` |
| `source` | no | Where content came from: `user`, `system`, `web`, `email`, `file`, `tool` |
| `tool_name` | no | Name of the tool (for `tool_call` and `tool_result`) |
| `args` | no | JSON object with the tool arguments |
| `content` | no | Text of the prompt, retrieved content, tool result or model output |

## Example

```json
{"timestamp": "2026-12-01T10:00:06Z", "session_id": "s-attack", "agent_id": "assistant-1", "event_type": "tool_call", "tool_name": "read_file", "args": {"path": "~/.ssh/id_rsa"}}
```

## Trust model

Everything in `content` is treated as **untrusted data**. AgentWatch only pattern-matches it and never follows instructions found inside it.

## Config (optional JSON)

- `trusted_domains`: domains the agent may legitimately contact
- `baselines`: map of `agent_id` to the list of tools that agent normally uses
