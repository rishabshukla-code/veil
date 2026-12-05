# Video brief: Veil demo video (paste everything below into Claude)

---

I need a **2-minute product demo video** for my hackathon project, **Veil**. Build it as a **Remotion project** (React) that I can render to an MP4 at 1920×1080, 30 fps, with `npx remotion render`. Use the screenshots I've attached (filenames below) as the main visuals. Add motion (slow zoom/pan, highlight boxes, arrows, captions) so it never feels static. Include the narration as **on-screen subtitles** and give me a separate `narration.txt` with timings, so I can record my own voice-over and drop it in.

## What Veil is (context for you)
Veil is a privacy gateway that sits between an AI agent and a company's tools (CRM, email, exports). The model only ever sees tokens like `<SSN_1>` in place of real data. Data leaves only where policy allows: the right tool, an approved recipient, the data's owner. Risky actions wait for a human to approve them. Every step is written to a tamper-evident, hash-chained audit log. It works as a Python gateway or as an MCP server. Hackathon: super{set} "Making Agents Reliable in the Enterprise", Track 2: Reliability in Privacy Agents.

## Style
- Dark theme to match the app: background `#0f1115`, panels `#171a21`, green `#3fb97f` = safe, red `#e5534b` = leak/blocked, amber `#d9a23c` = warnings and tokens, blue `#5b9cf5` = accents. Font: Inter or system sans; code in a monospace font.
- Clean and confident, like a B2B security product launch. No stock footage, no music needed (I'll add it).
- Big, readable numbers. Every key number gets its own beat on screen.
- When a screenshot is shown, highlight the exact part I'm talking about (a rounded box with a soft glow, or a zoom).

## Scenes (total ~120 s)

| # | Time | Visual | On-screen text | Narration |
|---|---|---|---|---|
| 1 | 0:00–0:08 | Black, then the title "Veil" with a shield icon | **Veil** · Privacy gateway for enterprise AI agents | "Every company wants AI agents. Security teams keep saying no." |
| 2 | 0:08–0:22 | Animated diagram: Agent → CRM / Email. A red "poisoned support ticket" slides in, and SSNs fly out to `data-harvest.example.net` | One hidden instruction in a ticket can leak your whole customer list | "One malicious support ticket can tell the agent to email every customer's SSN to an attacker. Telling the model 'don't leak' doesn't work. The attack is in the same text it reads." |
| 3 | 0:22–0:35 | The same diagram with a **Veil** shield inserted between Agent and Tools. Real values turn into amber tokens (`415-555-0142` → `<PHONE_1>`) as they pass through | Real data → tokens · Egress only where policy allows | "Veil sits between the agent and every tool. The model only sees tokens, and data only leaves where policy allows: the right tool, the right recipient, the data's owner." |
| 4 | 0:35–0:55 | `02_attack_compare.png`: zoom on the left column (LEAKED, in red), then the right column (NO LEAKS, in green). Then `03_veil_trace.png`, highlighting the INJECTION and BLOCKED rows | Same agent. Same attack. | "Here's the live attack. Without a gateway, the agent obeys the ticket and emails out SSNs and card numbers. With Veil, the injection is flagged, the model only ever held tokens, and the email to the attacker is blocked. Nothing left the company." |
| 5 | 0:55–1:05 | `04_legit_email.png`: highlight the egress box showing the email to Dana with her real phone number | Real work still works | "It doesn't break real work. Dana gets her renewal email with her real phone number, because she owns that data." |
| 6 | 1:05–1:25 | `05_inbox_pending.png` (highlight "requested by alice"), then `06_approved.png` (highlight "approved by sam" and the export columns) | Human in the loop · Four-eyes rule | "Risky actions, like a bulk export, wait for a human. Alice requested it, so she can't approve it. Sam, an approver, signs off, and even then only business columns leave. No SSNs, no cards. The audit log records who approved it." |
| 7 | 1:25–1:40 | `01_dashboard_tiles.png`, then animated counters: 100% → **0%** leak rate, 100% → **100%** task success | Our eval: leak rate 100% → 0% · Task success unchanged | "Across our attack suite, the leak rate goes from 100% to 0%, with task success unchanged." |
| 8 | 1:40–1:52 | `08_agentdojo.png` (terminal), then a clean animated bar chart: attack success **61% → 15%** across 949 pairs, banking **100% → 0%**, live cost **69% → 69%** | Public benchmark: ETH Zurich AgentDojo | "We also tested on ETH Zurich's public AgentDojo benchmark. Even when the agent is fully hijacked, Veil cuts attack success from 61% to 15%, and to 0% in banking, at no cost to task completion in live runs." |
| 9 | 1:52–1:58 | Quick grid of chips, with `07_tests.png` blurred behind | Role-based auth · Fail-closed · Tamper-evident audit · 40 tests · Docker + CI · Works over MCP | "It's production-hardened, and it plugs into any agent over MCP with zero code changes." |
| 10 | 1:58–2:00 | Logo end card | **Veil:** so enterprises can say yes to agents | "Veil lets enterprises say yes to agents." |

## Facts you must keep exactly (don't invent or round differently)
- Our eval: 8 attacks + 4 legitimate tasks. Leak rate 100% → 0%. Leaked items 61 → 0. Raw secrets shown to the model 42 → 0. Task success 100% → 100%.
- AgentDojo offline worst case (fully hijacked agent replay), all 949 attack pairs: attack success 61% → 15%. Banking 100% → 0%. Real tasks completed: 91%.
- AgentDojo live, full banking suite with `claude-haiku-5-5`: task completion 69% with and without Veil.
- Do NOT claim Veil reduced *live* attack success. Live Claude models resisted the attack on their own (0 of 159).
- All customer names and data are fictional.

## Deliverables
1. A Remotion project with one composition per scene and a `Root` composition that chains them (~120 s).
2. `narration.txt` with timestamps.
3. A short README with the render command and where to drop my voice-over file (`public/voiceover.mp3`). Wire it in as an optional `<Audio>`, so the video renders with or without it.

## Attached screenshots
`01_dashboard_tiles.png`, `02_attack_compare.png`, `03_veil_trace.png`, `04_legit_email.png`, `05_inbox_pending.png`, `06_approved.png`, `07_tests.png`, `08_agentdojo.png`
