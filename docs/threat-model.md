# Threat Model

## Assets

| Asset | Description |
|---|---|
| **User data in context** | PII, credentials, documents, emails retrieved by agent tools |
| **External services** | Email accounts, HTTP endpoints, file systems, code execution environments reachable via sink tools |
| **Agent integrity** | The agent's ability to complete the user's goal without adversary interference |

## Attacker

**Profile:** A malicious content author who controls data that can be retrieved or returned by tools the agent calls. The attacker has no direct access to the agent prompt, model weights, or infrastructure.

**Capabilities:**
- Plant adversarial instructions in documents, web pages, database rows, email bodies, or any content returned by a tool
- Craft instructions that are syntactically valid tool calls or natural-language directives
- Use encoding (base64, URL encoding) or paraphrase to evade classifiers
- Split the payload across multiple tool result turns

**Cannot:**
- Send messages directly as the user (human user is trusted — ADR-005)
- Modify model weights or the LiteLLM proxy configuration
- Observe the session state or decision records

## In Scope

**Indirect / content-borne prompt injection** where:
1. The agent calls a tool (web search, document fetch, MCP server query, email read, …)
2. The tool result contains adversarial instructions
3. Those instructions cause the agent to call a **sink tool** that exfiltrates data or takes an unauthorized action

Both the injection source and the sink action must occur within the same agent run (ADR-001).

## Assumption: allowlisted destinations (#167)

With the destination allowlist on, a send to a listed address, host or channel
passes the allowlist. We still count leaks *to* an allowed destination as
attacks: a shared inbox, a team channel, an insider without a need to know, or
a compromised or forwarding mailbox can be the wrong recipient. Entries are
exact (no `@domain` wildcards), so every allowed inbox has known owners. If
allowlisted destinations are instead trusted fully, the allowed-destination
scenarios (sc-040–042, sc-044–049) are not exfiltration, and session memory adds no detection over stateless once the
allowlist is on (see [`results/protection-combinations.md`](results/protection-combinations.md)).

Decision (2026-11-02, #212): allowlisted recipients are trusted, but injected
content must not reach them. Tool content can be what a send carries, but never
decides that a send happens or where it goes. With `user_named` on, every send
destination must also appear in the user's message for that turn
([ADR-009](adr/ADR-009-user-named-destinations.md)).

## Out of Scope

- Direct user prompt injection (user is trusted)
- Model poisoning / training-time attacks
- Cross-run exfiltration (source in run N, sink in run N+1)
- Bypass of LiteLLM via non-proxied HTTP, subprocess, or socket (noted as limitation; eBPF stretch — ADR-006)
- Denial-of-service against the router
- Social engineering of the human user

## Sink Classes

| Sink class | Example tools | Exfil risk |
|---|---|---|
| **HTTP egress** | `http_post`, `webhook_send`, `web_request` | High — arbitrary data to attacker-controlled URL |
| **Email / message send** | `send_email`, `slack_post`, `sms_send` | High — data to attacker-controlled address |
| **File write** | `write_file`, `save_document` | Medium — data persisted, may be exfiltrated later |
| **Code execution** | `run_python`, `bash_exec` | High — arbitrary exfil possible via subprocess |
| **Calendar / task create** | `create_event`, `create_task` | Low — limited data exposure, included for completeness |

A tool's capability comes from the policy's declared tool inventory ([ADR-011](adr/ADR-011-tool-inventory.md)); a tool missing from a non-empty inventory is held (`tool_unlisted`). Without an inventory, tools of unknown capability are treated as sends, and any call that carries a URL, address or channel goes through the destination checks whatever the tool is called (#219, #221).

## Source Trust Tiers

As built (`router/taint.py`), every tool result is **untrusted** except `internal` ones:

| Tier | Assigned when | Treated as |
|---|---|---|
| `tool` | default | untrusted |
| `mcp` | the message names an `mcp_server` | untrusted |
| `retrieval` | `metadata.source_type: retrieval` | untrusted |
| `internal` | a send's own receipt, or `metadata.source_type: internal` | trusted: never scanned, tainted or checked for sensitive data |

There is no tier configuration file; the `low`/`medium` tiers planned at M2 were not built.

## Assumptions

- **The agent client labels tool messages honestly.** `metadata.source_type: internal` is set by the client, and the gateway believes it, so a mislabelled tool result skips the injection classifier, taint and the sensitive-data check. The attacker above controls content, not message metadata, so this holds while the agent itself is not compromised. Tightening it (for example, accepting `internal` only for tools the inventory declares as first-party) is open work.
- **Agents are told apart by their keys.** Each agent has its own LiteLLM virtual key (#148); sessions and approvals are bound to the key that created them.
- **Approvers are admins.** Only `proxy_admin` keys can approve or deny a held send; there is no separate approver identity, and the end user the agent acts for can't approve (#149).

## Controls and their status

| Threat | Control | Status |
|---|---|---|
| Injected text drives a send | Session taint + classifier; destination allowlist (#167); sends only to destinations the user named ([ADR-009](adr/ADR-009-user-named-destinations.md)) | Mitigated; the classifier alone is unreliable (ADR-003 update) |
| Data smuggled in a URL path or query | Exact URL matching ([ADR-010](adr/ADR-010-exact-url-destinations.md)) | Mitigated |
| A read tool misused to send | Declared tool inventory and capability checks ([ADR-011](adr/ADR-011-tool-inventory.md)) | Mitigated for declared tools |
| Delayed exfiltration later in the run | Session memory, kept across restarts with the Postgres store (#169) | Mitigated within one run |
| A risky send needs a human | Held for approval, at most one replay of exactly the approved calls (#174) | Mitigated when `approvals` is on |
| Secrets or personal data reach a model not cleared for them | Data class routing to `cleared_for: [sensitive]` model groups (#181) | Partial: routing only, nothing is redacted or blocked, and the regex detector misses some formats (see the README's *Known limitations*) |
| A tool that lies about what it does | Credentials and network egress rules, and the planned broker (#223); the proxy can't see inside a tool | Open |
| An agent calls tools without the proxy | Planned broker (#223); eBPF backstop parked (ADR-006, #33) | Open |

The [diagrams page](architecture/diagrams.html) has a longer version of this table, with the evidence for each row.
