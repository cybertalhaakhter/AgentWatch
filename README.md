# AgentWatch

SOC-style detection and monitoring for AI agents. **Status: early concept, work in progress.**

## The problem
Companies are deploying LLM agents with tools (email, files, code execution) faster than security teams can monitor them. There is little SOC-style detection, logging, and response for agents in production.

## Planned approach
- Normalize agent logs into a common schema (prompt, tool call, arguments, output, session)
- Detection-as-code rules, each with a test log, mapped to MITRE ATLAS and the OWASP LLM Top 10
- Examples: prompt injection in retrieved content, abnormal tool calls, data exfiltration through tool arguments
- Alerts sent to a SIEM such as Wazuh
- Human-in-the-loop: AgentWatch recommends, and an analyst decides
## Design goal: fewer, better alerts
SOC analysts face thousands of alerts, many of them false positives. AgentWatch is designed around one question: which alert matters?

- Correlates events from one agent session into a single incident timeline
- Scores risk across a chain of signals instead of alerting on single events
- Learns each agent's normal tool usage to reduce false positives
- Explains every alert: what happened, why it fired, the evidence, and the next step
- Publishes measured results: events to alerts to incidents, and the false-positive rate

## Roadmap
- [ ] Log schema
- [ ] Demo agent in an isolated lab
- [ ] First 10 detection rules with tests
- [ ] Wazuh integration
- [ ] Measured detection and false-positive rates

## Scope and safety
Attack simulations will only run against my own lab agent. No weaponized tooling.

## Author
Talha Zooq Akhtar: [GitHub](https://github.com/cybertalhaakhter)

## License
MIT
