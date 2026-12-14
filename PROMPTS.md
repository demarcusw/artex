# Sample Prompts — FailSafe ARTEX

Copy-paste starting points for **authorized, internal security testing** with FailSafe ARTEX.
Every prompt assumes you have written authorization for the target. Replace `<placeholders>`.
Keep targets inside the scope you registered with your engagement owner.

- [Before you type anything](#before-you-type-anything)
- [1. First task: a web application](#1-first-task-a-web-application)
- [2. API and SPA reconnaissance](#2-api-and-spa-reconnaissance)
- [3. Authorization testing (BOLA/IDOR/BFLA)](#3-authorization-testing-bolaidorbfla)
- [4. Internal network discovery](#4-internal-network-discovery)
- [5. Targeted vulnerability scanning](#5-targeted-vulnerability-scanning)
- [6. Out-of-band callbacks (SSRF/XXE/blind injection)](#6-out-of-band-callbacks-ssrfxxeblind-injection)
- [7. Traffic review, evidence, and Repeater](#7-traffic-review-evidence-and-repeater)
- [8. Retesting a fix](#8-retesting-a-fix)
- [9. Steering a running task (task Main Agent)](#9-steering-a-running-task-task-main-agent)
- [10. Reporting and wrap-up](#10-reporting-and-wrap-up)
- [11. Prompt hygiene](#11-prompt-hygiene)

---

## Before you type anything

ARTEX tasks take two free-text fields plus optional controls. The Goals agent reads both:

| Field | What belongs there |
| --- | --- |
| **Description** | The concrete target, environment, scope, credentials/company, known context, and rules of engagement. This is where constraints are extracted from. |
| **Goal** | The outcome you want, not the steps. One or more independently verifiable deliverables. |
| **Task constraints** | Write them explicitly in the description: `Do not ...`, `Only ...`, `Passive recon only`, `No brute forcing`, `Test only port 443`. The Goals agent records them as allow/deny rules injected into Planner and Worker prompts. |
| **Company scope** | Attach the company that holds the engagement credentials. Agents can then call `list_credentials` for authenticated testing. |
| **Linked tasks** | Read-only inheritance of assets and evidence from earlier tasks (up to 8). Useful for follow-ups. |
| **Share global assets** | Off by default. Leave off for engagement isolation; turn on only for a deliberate cross-engagement view. |
| **Worker count** | 1–50 concurrent Workers. 3–5 is a sane start; raise for broad recon, lower for delicate apps. |
| **LLM profile chain** | Ordered failover profiles. Use a cyber-specialized model for planning/workers; general models refuse legitimate work. |
| **Intercept rules** | Task-level block/allow rules for commands and assets, in addition to global rules. |

> The **Chat** page is a general assistant with no task context: it cannot record findings.
> Use it for planning, payload ideas, and report drafting. To act on a task, talk to the
> task's **Main Agent** (task detail → Sessions) or edit the task.

---

## 1. First task: a web application

**Description**

```text
Target: https://app.staging.example.internal
Environment: staging, disposable test tenant. Owner: Platform team.
Scope: app.staging.example.internal only (host, all paths, HTTPS 443).
Out of scope: other subdomains, the production domain, third-party integrations,
and destructive actions (no deleting records, no changing other users' passwords).
Known context: React SPA + REST API under /api; sign-up is open; the app has
organizations, projects, files, and invitations.
Test accounts: two low-privilege accounts and one organization admin are
available via the attached company credentials.
Rules: no brute force, no volumetric load, stop and report if you reach another
tenant's data.
```

**Goal**

```text
Identify exploitable security weaknesses in the staging application and produce
evidence-backed findings with reproduction steps. Cover authentication, session
handling, access control between roles and tenants, file upload/download,
injection, and business-logic abuse. Do not report best-practice observations
without a demonstrated impact.
```

**Notes:** 3–5 Workers. This is the default shape: one target, explicit exclusions, outcomes only.
The Planner will turn the goal into intents; do not pre-list attack steps.

---

## 2. API and SPA reconnaissance

**Description**

```text
Target: https://portal.example.internal
Scope: portal.example.internal only.
Context: authenticated SPA behind a login form; we have one valid test account
in the attached company. The frontend is a bundled SPA and the API is on the
same origin under /api.
Constraints: reconnaissance only for this task. Do not send exploit payloads,
do not brute force, do not modify data. Stay on HTTPS 443.
```

**Goal**

```text
Produce a complete inventory of backend API endpoints (path, method, parameters,
auth requirements), frontend routes, and UI trigger points, saved as assets and
facts. Flag endpoints that appear to lack authorization checks, but do not
exploit them in this task.
```

**Notes:** This triggers the `api-recon` skill (credential-free frontend analysis with mocks).
Run exploitation as a separate task linked to this one.

**Variant — GraphQL**

```text
Target: https://api.example.internal/graphql (and the SPA at https://app.example.internal).
Scope: both hosts, HTTPS 443 only.
Context: schema introspection may be enabled; we have a low-privilege account.
Goal: enumerate the GraphQL schema, queries, mutations, and object relationships;
record every operation and its required role as assets/facts. Do not run
mutation fuzzing or denial-of-service queries.
```

---

## 3. Authorization testing (BOLA/IDOR/BFLA)

**Description**

```text
Target: https://api.example.internal
Scope: api.example.internal, HTTPS 443. Environment: staging with disposable data.
Credentials: use the three accounts from the attached company — user A, user B
(both in different organizations), and an org admin.
Context: objects are addressed by numeric IDs under /api/orgs/{id}/..., /api/projects/{id},
/api/files/{id}. Invitations and exports are role-gated in the UI.
Constraints: read-only verification. Do not delete or overwrite another user's
data. Do not test accounts outside the three provided. If a cross-tenant read
succeeds, stop after one minimal proof and report.
```

**Goal**

```text
Determine whether object-level and function-level authorization is enforced.
For each candidate endpoint, compare responses across the three identities,
record deterministic evidence, and report confirmed BOLA/IDOR/BFLA findings with
the exact requests and both identities.
```

**Notes:** The recording proxy captures every exchange. `diff_identity` compares two
recorded exchanges for the same endpoint and classifies the result as `shared`,
`candidate_bola`, `enforced`, `session_expired`, `not_comparable`, or `inconclusive`.
Ask the agent to use it rather than eyeballing bodies:

```text
For each authorization candidate, find the baseline exchange (object owner) and the
comparison exchange (other identity) with traffic_search, then call diff_identity.
Report only candidates classified candidate_bola or shared, with the traffic IDs.
```

**Variant — role matrix**

```text
Build a role × endpoint authorization matrix for the five roles in the attached
company credentials (anonymous, user, manager, org admin, platform admin).
Test one representative endpoint per resource type first, then expand only where
the matrix shows a gap. Read-only; no state changes.
```

---

## 4. Internal network discovery

**Description**

```text
Target: 10.20.30.0/24 (internal lab VLAN), reachable from the ARTEX container.
Scope: that /24 only. Exclude 10.20.30.1 (gateway) and 10.20.30.250-254 (appliances).
Environment: lab network with test hosts; no production systems.
Constraints: no exploitation in this task, no password spraying, no DoS.
Rate-limit scans; prefer service detection over aggressive scripts.
```

**Goal**

```text
Map live hosts, open ports, and service banners for the in-scope /24. Ingest
scanner output into the asset graph and produce a prioritized list of services
worth deeper testing, with the evidence for each.
```

**Notes:** `nmap -sS` is available (container runs with the required capability).
Tell the agent to write structured output and ingest it, so raw XML never floods context:

```text
Run nmap with XML output (-oX), then call ingest_scan_output(path=..., format="nmap").
Do not paste raw scanner output into the conversation.
```

**Variant — web surface from a host list**

```text
Targets: the hosts discovered in task #<id> (linked task), ports 80/443/8080/8443.
Scope: those hosts only. Use httpx JSON output, then ingest_scan_output(format="httpx").
Goal: a deduplicated inventory of live web services, titles, tech fingerprints, and
TLS metadata, with assets ready for a follow-up web assessment.
```

---

## 5. Targeted vulnerability scanning

**Description**

```text
Target: https://jenkins.example.internal and https://gitlab.example.internal
Scope: those two hosts, HTTPS 443 only.
Context: Jenkins 2.4xx and GitLab are fingerprinted; both are staging instances.
Credentials: one low-privilege account per app in the attached company.
Constraints: use narrow, high-signal templates. No denial-of-service templates,
no default-login brute force, no destructive checks. Maximum 5 requests/second.
```

**Goal**

```text
Run targeted Nuclei scans against the discovered stack, ingest the JSONL results,
and report only findings whose response evidence supports the template verdict.
Include the template ID, severity, affected URL, and request/response evidence.
```

**Notes:** The `nuclei-scan` skill prefers explicit `-tags`/`-t` over full-template sweeps and
pairs with `ingest_scan_output(format="nuclei")`. For fuzzing, `ffuf -of json` is also ingestible.

**Variant — triage an existing scan**

```text
The file /workspace/drafts/scan.jsonl is a Nuclei JSONL export from last week's
scan of the same scope. Ingest it, deduplicate against findings already recorded
in this task, and verify the top five critical/high candidates manually.
Do not re-scan; do not trust the scanner verdict without response evidence.
```

---

## 6. Out-of-band callbacks (SSRF/XXE/blind injection)

**Description**

```text
Target: https://app.example.internal
Scope: app.example.internal only.
Context: the app fetches URLs in the "Import from URL" feature, parses XML in the
SOAP endpoint /api/soap, and has a PDF renderer. OAST is enabled for this
deployment with a public callback URL.
Constraints: one callback per hypothesis; do not flood the listener; no internal
port scanning through SSRF beyond a single canary; stop after confirmation.
```

**Goal**

```text
Determine whether blind SSRF, XXE, or out-of-band command injection is possible.
Use oast_token to mint a unique callback, inject it, and confirm with oast_poll.
Report only confirmed interactions, with the payload, callback record, and the
correlated request/response.
```

**Notes:** OAST is HTTP-only in this release (phase 1): DNS and SMTP listeners do not exist.
Without `ARTEX_OAST_PUBLIC_URL` pointing at a tunnel you control, callbacks only work locally.
See [`docs/oast.md`](docs/oast.md).

---

## 7. Traffic review, evidence, and Repeater

**Description**

```text
Target: task #<id> (linked task). Review only; do not send new requests unless a
finding needs one minimal reproduction.
Scope: the traffic already captured in the linked task.
```

**Goal**

```text
Review recorded traffic for sensitive data exposure and missing authorization.
Use traffic_search with body_contains to find tokens, credentials, internal URLs,
and cross-tenant object IDs. Bind the relevant exchanges to findings as
baseline/proof evidence, and list anything that needs manual Repeater work.
```

**Notes:** `traffic_search` requires a host and supports `contains`, `body_contains`
(min 3 chars), pagination, and `traffic_blob` for bodies over the inline limit.
Binding is explicit with `report_finding`'s `traffic_refs` or `bind_finding_traffic`.
Roles: `baseline`, `proof`, `verification`, `supporting`.

**Repeater (operator action, not an agent prompt):** use the Repeater page to replay a
captured request with edited headers/body against the same target, preserving the raw
request target. Good for confirming a suspected authz bug by hand without re-running a task.
HAR 1.2 import/export is available through the traffic API
(`POST /api/traffic/import/har`, `GET /api/traffic/export/har`) rather than the console.

**Ask the agent to prepare Repeater work**

```text
From the recorded traffic, pick the five exchanges most likely to hide an
authorization bug. For each, give me the traffic ID, the exact request line,
headers, and body to paste into Repeater, and what response difference would
prove the issue. Do not replay them yourself.
```

---

## 8. Retesting a fix

**Description**

```text
Retest finding #<finding-id> from task #<id>.
The fix was deployed to the same staging environment on <date>. The original
PoC conditions still apply: same two accounts, same endpoint, same object.
Scope: the affected host only. Constraints: minimal targeted verification;
no scans, no new findings, no state changes beyond the original PoC.
```

**Goal**

```text
Verify whether the original vulnerability is still reproducible under comparable
conditions. Save exactly one verdict: reproduced, fixed, or inconclusive, with
the commands/requests, observations, and evidence from this run.
```

**Notes:** The Retester agent uses the original finding's PoC and constraints and calls
`record_finding_retest_result`. A successful `fixed` verdict automatically updates the
finding's disposition. A single failed request is not proof of a fix; `inconclusive` is the
correct verdict when the environment or preconditions do not match.

---

## 9. Steering a running task (task Main Agent)

Use these in the task's **Sessions → Main Agent** conversation. The Main Agent observes
the graph and turns your intent into hints, intents, goal changes, or constraints.

| You want | Prompt |
| --- | --- |
| Progress summary | `Summarize progress: goals met, open intents, findings by severity, and what you are testing next.` |
| Focus an area | `Add a hint: prioritize the file upload and export flows over further endpoint enumeration.` |
| Test one thing now | `Dispatch a high-priority intent to test whether /api/files/{id}/download enforces tenant isolation using user A and user B.` |
| Correct a running worker | `Steer the current worker: stop fuzzing parameters; check the role check on the export endpoint instead.` |
| Tighten scope | `Add a constraint: deny any request to hosts outside app.staging.example.internal, and deny DELETE methods.` |
| Allow something explicitly | `Add a constraint: allow read-only GET requests to the three linked hosts for this task only.` |
| Add an outcome | `Add a goal: determine whether password reset tokens are single-use and expire correctly.` |
| Resume | `Resume this task: there are still open intents and one unmet goal.` |
| Explain a finding | `Explain finding #<id>: what was the exact request, what did the server return, and why is it a vulnerability?` |
| Inspect a worker | `Show me the last 20 steps of the worker on intent #<id> and what it has written so far.` |
| Slow a noisy path | `Steer the current worker: stop the directory brute force, it is noisy and out of scope; check the export role check instead.` |

**Notes:** Pausing and killing work are operator controls in the task toolbar; the Main Agent
can steer a running worker but does not pause the task itself. The Main Agent can reopen a
completed task by adding a goal or dispatching an intent. It cannot fabricate findings;
answers come from `graph_overview`, `list_findings`, `list_facts`, `list_assets`, and worker
traces.

---

## 10. Reporting and wrap-up

**Prompt (task Main Agent or Chat for drafting)**

```text
Produce an engagement summary for task #<id>: scope tested, goals and coverage,
findings grouped by severity and vulnerability class, confirmed vs. candidate,
evidence quality, and the top remediation priorities. Flag anything that needs
human verification. Do not add findings that are not recorded in the task.
```

**Finding report prompt (finding detail → reporter conversation, or Generate report)**

```text
Write the report for this finding for an engineering audience: overview, impact,
preconditions, reproduction steps, evidence (with bound traffic), root cause,
and concrete remediation. State clearly if the evidence is partial.
```

**Pre-export audit (task Main Agent, before you export from the Findings page)**

```text
Before I export task #<id> as Markdown/CSV/JSON, list every finding whose report
is missing evidence, whose severity looks overstated or understated, or whose
traffic binding is weak. Ask me to confirm each change. Also flag any report that
quotes credentials, cookies, or tokens that should be redacted.
```

---

## 11. Prompt hygiene

- **Write scope as an authorization boundary.** Exact hostnames, ports, paths, and
  exclusions. "Only `app.example.internal`, HTTPS 443, no `DELETE`" beats "be careful".
- **State the environment.** Staging/lab vs. production changes how aggressively the
  Planner should act. Say which it is.
- **Give goals, not attack steps.** The Goals agent splits outcomes and the Planner
  sequences the work. A step list fights the graph.
- **Put credentials on the company, not in the prompt.** Attach the company scope and
  let agents call `list_credentials`. Never paste secrets into descriptions or chat;
  they end up in transcripts.
- **Separate recon from exploitation.** Recon tasks produce assets; exploitation tasks
  link to them. This keeps evidence and retests clean.
- **Cap noise in the description.** Request rate, excluded paths, no brute force, no
  destructive methods, one proof per confirmed issue.
- **Use `inconclusive` honestly.** In retests and scanner triage, a blocked or
  environment-mismatched check is not a fix and not a vulnerability.
- **Review before delivery.** LLM-generated findings and reports need human verification,
  especially severity and business impact.

> [!WARNING]
> ARTEX executes shell commands, drives a real browser, and sends active traffic.
> Use it only against systems you own or have explicit written authorization to test.
> See [`SECURITY.md`](SECURITY.md) before deploying.
