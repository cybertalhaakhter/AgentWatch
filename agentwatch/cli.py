"""Command line: python -m agentwatch <log.jsonl> [--config file] [--json]."""
from __future__ import annotations

import argparse
import json
import sys

from .engine import build_incidents, load_config, load_events, run_rules


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentwatch", description="Detect suspicious AI agent activity.")
    parser.add_argument("logs", nargs="+", help="one or more JSONL agent logs")
    parser.add_argument("--config", help="JSON config with trusted_domains and baselines")
    parser.add_argument("--json", action="store_true", help="print incidents as JSON")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    events = []
    for path in args.logs:
        events.extend(load_events(path))

    alerts = run_rules(events, config)
    incidents = build_incidents(alerts)

    if args.json:
        print(json.dumps(incidents, indent=2))
        return 0

    print(f"Events: {len(events)} | Alerts: {len(alerts)} | Incidents: {len(incidents)}")
    for inc in incidents:
        flag = " [injection chain]" if inc["chain_detected"] else ""
        print(f"\n[{inc['priority'].upper()}] session {inc['session_id']} "
              f"(agent {inc['agent_id']}, score {inc['score']}){flag}")
        for a in inc["alerts"]:
            print(f"  - {a['rule_id']} {a['title']} ({a['severity']})")
            print(f"    evidence: {a['evidence']}")
            print(f"    next step: {a['next_step']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
