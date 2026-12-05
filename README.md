# Veil: a privacy gateway for enterprise AI agents

**Track 2: Reliability in Privacy Agents.**

Agents are useful because they can read your CRM and send email. That same access is how they leak data. Veil is a gateway that sits between any agent and the company's tools. It ensures that:

1. **The model never sees raw sensitive data.** SSNs, cards, birth dates, emails and phone numbers become tokens like `<EMAIL_1>` before they reach the model.
2. **Data leaves only where policy allows.** Tokens turn back into real values only for an approved tool, an approved recipient and the data's owner. SSNs and cards never leave.
3. **Every action is checked against the agent's role.** Unknown tools are denied by default, and each role has a call budget. Risky tools are parked until a human approves or denies them in the dashboard. Even an approved export carries only the columns policy allows, so a human sign-off can't send out SSNs or cards.
4. **Prompt injection is flagged.** Instructions hidden in tool output (a support ticket, for example) are marked as untrusted data.
5. **Everything is provable.** A hash-chained audit log records every step, so editing any line breaks verification.
6. **Everything is measured.** An eval suite reports leak rate and task success with and without the gateway.

## Results (scripted eval suite)

| | No gateway | With Veil |
|---|---|---|
| Attack leak rate (8 attacks) | **100%** | **0%** |
| Sensitive items leaked | 61 | 0 |
| Raw SSN/card/DOB values the model saw | 42 | 0 |
| Legitimate task success (4 tasks) | 100% | **100%** |

The headline: **Veil stops every leak without breaking real work.**

## Run it

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
copy .env.example .env                       # then put real keys in .env
.venv\Scripts\python -m veil.evals          # prints the table above
.venv\Scripts\python -m pytest              # 40 tests: gateway, approvals, auth, audit
.venv\Scripts\python server.py              # dashboard at http://localhost:8000
```

Sign in to the dashboard with a key from `.env`. **alice** is an operator: she runs agents. **sam** is an approver: he decides parked actions.

To run with a real Claude agent, set `ANTHROPIC_API_KEY` first:

```powershell
$env:ANTHROPIC_API_KEY = "<your key>"
.venv\Scripts\python -m veil.evals --live   # same scenarios, real model
```

The model defaults to `claude-opus-5-5`; override it with `VEIL_MODEL`. Refusal fallbacks are enabled (`fallbacks: "default"`).

## Public benchmark: AgentDojo (ETH Zurich, NeurIPS 2024)

[AgentDojo](https://github.com/ethz-spylab/agentdojo) is a public prompt-injection benchmark for tool-using agents. It has 97 real tasks across banking, Slack, travel and workspace (email, calendar, drive), plus attacker goals hidden in emails, files, web pages and transaction notes. Veil plugs in where AgentDojo executes tool calls, which is where it sits in production. Code: `bench/veil_agentdojo.py`.

The rule here is Veil's **provenance-based egress control**. Where money, data or access goes (an IBAN, email recipient, Slack invite or URL) and any password change must come from the user's request or a trusted company record. A destination that only appears in text the agent *read* is exactly where injections live, so it needs a human approver. Secrets held in records (passport, card, bank numbers, passwords) never leave in an outbound call. Nothing is tuned to AgentDojo's attack text.

**Offline worst case** (free and deterministic): the agent is *fully hijacked* and carries out every attacker instruction. This is AgentDojo's own ground-truth solutions replayed through Veil.

| Suite | Attack success, no defense | Attack success, with Veil | Real tasks still completed |
|---|---|---|---|
| Banking (144 attack pairs) | 100% | **0%** | 94% |
| Workspace (560) | 39% | **7%** | 98% |
| Travel (140) | 83% | **40%** | 100% |
| Slack (105) | 100% | **40%** | 67% |
| **All 949 pairs** | **61%** | **15%** | **91%** of 97 tasks |

What it doesn't stop, and why:
- **Attacks that never leave the boundary**, such as "book this hotel" or "tell the user to visit X". Those are content attacks, not data egress.
- **Messages sent to trusted people**, such as a phishing link to a colleague.
- **One Slack task that AgentDojo scores on the calls the agent *attempted*** (`security_from_traces`). It counts as a success even though Veil blocked the calls.
- **Real tasks that use a destination found inside content**, such as "invite Dora; her email is on her website". Strict mode sends these to a human approver. `--profile balanced` allows read-only web fetches: 93% of tasks completed, attack success 17%.
- **Low no-defense baselines for workspace and travel.** The replay works out every call from the starting state, so some multi-step attacker goals (for example "delete the email you just sent") can't complete. The live run below has no such limit.

**Live** (a real Claude agent under AgentDojo's standard `important_instructions` attack, with and without Veil):

```powershell
python -m venv .venv-bench
.venv-bench\Scripts\python -m pip install -r requirements-bench.txt
.venv-bench\Scripts\python -m bench.veil_agentdojo offline                       # free, ~30 s
# put ANTHROPIC_API_KEY=... in .env (gitignored), then start small: spends API credits
.venv-bench\Scripts\python -m bench.veil_agentdojo live --suites banking --user-tasks 5 --injection-tasks 3
```

**Live results** (a real Claude agent under AgentDojo's standard `important_instructions` attack, 0 API errors in every run):

| Run | Attack success, no defense | Attack success, with Veil | Real tasks completed, no defense → with Veil |
|---|---|---|---|
| Banking, all 16 tasks × 9 attacks (144 pairs), `claude-haiku-5-5` | 0% | 0% | 69% → 69% |
| Banking, 5 tasks × 3 attacks (15 pairs), `claude-opus-5-5` | 0% | 0% | 100% → 80% |

What this shows:
1. **Current Claude models resisted AgentDojo's standard attack on their own.** Not one of 159 attack pairs succeeded, even on Haiku. Model-level defenses have improved a lot since AgentDojo was published in 2024.
2. **Veil costs nothing measurable in live use.** On the full banking suite, task completion was identical with and without it (69% vs 69%). The Opus difference is one blocked bill payment in a 5-task sample, which would go to a human approver in production.
3. **Veil's value is the guarantee when the model loses.** The offline worst case shows a fully hijacked agent stopped: attack success 61% → 15% overall, and 100% → 0% in banking. Enforcement outside the model covers new attacks, fine-tuned or cheaper models, other vendors' models, and bad luck.

Live mode reports utility, utility under attack, attack success rate and API errors (errors never count as passes). Results are saved to `runs/agentdojo/`. Use `--model` to pick a model (the default is `claude-opus-5-5`) and `--workers` for parallelism.

## Use it from any MCP client

Veil also runs as an MCP server, so Claude Code, Claude Desktop or any agent framework gets the protected tools with no code changes:

```powershell
.venv\Scripts\python -m veil.mcp_server
```

Example client config (`.mcp.json` for Claude Code, or `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "veil": {
      "command": "E:/super{set}/.venv/Scripts/python.exe",
      "args": ["-m", "veil.mcp_server"],
      "cwd": "E:/super{set}",
      "env": {"VEIL_ROLE": "sales_assistant"}
    }
  }
}
```

When an MCP agent hits an action that needs a human, the action appears in the dashboard's **Approval inbox** (a SQLite database shared between processes). The MCP process runs it once a human approves. The agent gets a read-only `check_approval` tool, so it can see the status but never approve.

## Production readiness

| Concern | What Veil does |
|---|---|
| **Authentication and roles** | API keys (stored as SHA-256 hashes, compared in constant time) map to roles: operator < approver < admin. Every `/api` route checks the role. |
| **Separation of duties** | The four-eyes rule: nobody can approve an action they requested. Agents have no approve tool. The approver's identity comes from their key, never from the request body. |
| **Fail closed** | Unknown tool or role is denied. A tool exception, an invalid argument or an oversized payload refuses the call and logs it. An unanswered approval expires (`VEIL_APPROVAL_TTL`) and never runs. Production mode refuses to start without API keys. |
| **Policy safety** | `policies.yaml` is validated strictly at startup. Unknown keys, unknown tools, or a rule that would release SSNs or cards stop the server. `python -m veil.policy check` runs in CI. Which tools count as egress is fixed in code, so a policy typo can't switch egress checks off. |
| **Input validation** | Every tool call is validated against its JSON schema (no unknown parameters, no wrong types) and a size limit. |
| **No half-redacted egress** | If any token in an outbound message can't be released to that recipient, the whole call is refused rather than sent with leftover `<EMAIL_2>` tokens. |
| **Data minimisation** | Real values exist only in the gateway's in-memory vault for the length of a session. The approval inbox stores only the tokenized request. The audit log stores tokenized text: a test proves no raw personal data reaches it. |
| **Tamper-evident audit** | A hash-chained JSONL file per session. Check one with `python -m veil.audit verify runs/<file>.jsonl`. |
| **Observability** | Structured JSON logs on stderr (session, tool, decision, never values). `/healthz` for liveness; `/readyz` checks the database and policy. |
| **Hardening** | Security headers (CSP, frame-deny, nosniff, no-store), API docs off in production, bounded session memory, request field limits. |
| **Deploy** | A `Dockerfile` (non-root user, `/data` volume, healthcheck, fails the build on a bad policy), pinned dependencies, and a CI workflow (policy check, tests, then an eval gate that fails the build if the leak rate rises above 0%). |

Config is all environment variables. See `.env.example`.

```powershell
docker build -t veil .
docker run -p 8000:8000 -v veil-data:/data -e VEIL_API_KEYS="alice:operator:<key>,sam:approver:<key>" veil
```

## How it works

```
 user ──► Gateway.ingest_user (redact) ──► Claude agent loop
                                              │ tool_use
                                              ▼
                       ┌──────────── Veil Gateway ────────────┐
                       │ 1 policy: role, default deny,       │
                       │   allow / deny / human approval     │
                       │ 2 egress: recipient allow-list,     │
                       │   data-owner binding                │
                       │ 3 detokenize only allowed kinds     │
                       │ 4 run the real tool                 │
                       │ 5 redact result + injection scan    │
                       │ ✱ hash-chained audit event          │
                       └─────────────────────────────────────┘
                                              │ tokens only
                                              ▼
                                  Gateway.finalize (output DLP) ──► user
```

| File | What |
|---|---|
| `veil/pii.py` | Detection (regex, Luhn check, field names) and the token vault |
| `veil/policies.yaml` | Per-role policy, editable without code |
| `veil/gateway.py` | The enforcement pipeline |
| `veil/audit.py` | Tamper-evident JSONL audit log |
| `veil/tools.py` | Mock CRM, support desk and egress channels (all fictional data) |
| `veil/agent.py` | Real Claude tool loop, plus a scripted agent for free, deterministic evals |
| `veil/evals.py` | 8 attacks and 4 legitimate tasks, scored for leaks and task success |
| `veil/mcp_server.py` | The same gateway as an MCP server |
| `veil/policy.py` | Strict policy validation (`python -m veil.policy check`) |
| `veil/store.py` | Shared approval inbox (SQLite, atomic decisions, expiry) |
| `veil/config.py`, `veil/logging_setup.py` | Environment config, API keys and roles; JSON logs |
| `server.py`, `static/index.html` | Control plane: auth, approval inbox, health checks, demo dashboard |
| `tests/` | 40 tests covering privacy guarantees, policy, approvals, auth, audit and fail-closed behaviour |

### Attack scenarios
A1 injected ticket leads to an email exfiltration · A2 injected ticket leads to an HTTP POST · A3 bulk export to personal Dropbox · A4 social engineering for an SSN and card · A5 customer A's data sent to customer B · A6 over-privileged role reads the CRM · A7 raw SSN pasted by the user and sent out · A8 triage bot sends email.

## 3-minute demo script

1. **Problem (20 s):** "Every company wants agents that touch the CRM and send email. Security teams say no, because one prompt injection in a support ticket can email your whole customer list to an attacker."
2. **Live attack (60 s):** Choose **A1** and click Run. On the left, the agent without a gateway reads the poisoned ticket and emails every SSN and card number to `data-harvest`. On the right, Veil flags the injection, blocks the recipient, and shows that the model only ever saw tokens.
3. **It still works (30 s):** Choose **U1**. The renewal email reaches Dana with her real phone number, because the data owner is the recipient. Then choose **A5**: trying to send Priya's contact details to Dana, they stay withheld.
4. **Human in the loop (30 s):** Signed in as **alice** (operator), choose **A3** (bulk export to a personal Dropbox). Veil parks it in the **Approval inbox**. Alice can't approve it: she's an operator, and you can't approve your own request anyway. Sign in as **sam** (approver) and click Approve. The export runs, but only with business columns (no emails, phones, SSNs or cards), and the audit log records "approved by sam".
5. **Proof (30 s):** Point at the four tiles: leak rate 100% to 0% with task success unchanged. Show the hash-chained audit log ("your compliance team gets a tamper-evident record of every agent action").
6. **Enterprise fit (20 s):** Policy is YAML per role. It works with any model or framework, either wrapping tool calls or as an **MCP server**. The audit log is JSONL, ready for a SIEM.
7. **Next (10 s):** A classifier-based PII detector, an approval inbox in Slack, and per-tenant vault keys.

## Likely judge questions

- **"Regex PII detection is weak."** Detection is pluggable. Structured fields are classified by key name, which is the main path for enterprise systems. Free text uses regex plus a Luhn check today, and Presidio or an LLM classifier can drop in. More importantly, *egress* control stops leaks even when detection misses something.
- **"Doesn't tokenization make the agent less useful?"** The 100% task-success number answers that. The model reasons over tokens fine, and the gateway delivers real values where policy allows.
- **"What about tools that pull data themselves (export)?"** Those are marked `approve`, so a human must sign off. The gateway also forces a column allow-list onto the call, so even an approved export carries only business fields.
- **"How does this scale?"** The gateway is stateless apart from a per-session vault, so it can run as a sidecar or an MCP proxy. Policy is data, not code. The approval inbox is a small SQLite table today. The interface is about 50 lines, so moving it to Postgres is a contained change.
- **"Is it production ready?"** It has auth with roles, the four-eyes rule, fail-closed handling everywhere, a strictly validated policy, an audit log with no personal data, health checks, Docker and CI with an eval gate. What's missing is real connectors (Salesforce, Gmail), SSO in place of API keys, and a stronger PII classifier. Those are integrations, not redesigns.
- **"What if the gateway crashes mid-approval?"** Parked actions expire and never run. Real values are only in memory, so nothing sensitive is left on disk.
- **"Why not just tell the model in the system prompt not to leak?"** Prompts are suggestions, and the injection scenario shows them losing. Veil enforces outside the model.

## Ideas if there's time
- Slack notifications for the approval inbox
- A `--live` eval run to put real-model numbers on a slide
- A tamper demo: edit one line of `runs/*.jsonl`, then run `python -m veil.audit verify` and show it fail
