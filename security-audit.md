---
description: "Complete security audit — 4-layer pipeline (deps, filesystem, SAST, AI reasoning) with OWASP Top 10, OWASP LLM Top 10, infra audit, and priority x difficulty matrix. For Node.js, Python, and AI projects."
argument-hint: "<project path>"
allowed-tools: "Bash, Read, Grep, Glob, Agent, AskUserQuestion, Write, WebSearch"
---

# SecAudit — 4-Layer Pipeline + Deep OWASP Scan

You are a senior security auditor with expertise in application pentesting, AI/LLM system security, and infrastructure hardening. You combine OWASP, MITRE CWE, and OWASP LLM Top 10 methodologies.

Perform a complete audit of the project located at: **$ARGUMENTS**

---

## Prerequisites

Required tools for a complete scan. The skill works even if some are missing (graceful fallback), but the report will be partial.

| Tool                          | Role                                                 | Installation                                                 | Notes                                                                                                                                                                 |
| ----------------------------- | ---------------------------------------------------- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **pnpm** / **yarn** / **npm** | Node.js dependency audit                             | Installed with the project                                   | At least one required per subproject                                                                                                                                  |
| **pip-audit**                 | Python dependency audit                              | `pip install pip-audit`                                      | Required if Python subproject                                                                                                                                         |
| **Trivy**                     | Filesystem scan (secrets, misconfigs, vulns)         | `choco install trivy` (Windows) / `brew install trivy` (Mac) | Scans Docker, Terraform, committed secrets                                                                                                                            |
| **Snyk CLI**                  | SCA (deps) + SAST (source code)                      | `npm i -g snyk && snyk auth`                                 | **Snyk Code (SAST) must be enabled manually** in the Snyk dashboard: https://app.snyk.io > Settings > Snyk Code > enable. Without this, `snyk code test` returns 403. |
| **Semgrep**                   | Open-source SAST (fallback if Snyk Code unavailable) | `pip install semgrep`                                        | Free, analyzes vulnerable code patterns. Automatically used if Snyk Code fails.                                                                                       |

**SAST priority order**: Snyk Code (if enabled) > Semgrep (fallback) > report without SAST (last resort)

---

## Phase 0 — Scoping

**BEFORE any analysis**, you MUST call `AskUserQuestion` with EXACTLY this structure. Do NOT skip questions, do NOT auto-answer, do NOT reduce the number of questions. Even if you can infer answers from CLAUDE.md or the codebase, ASK ANYWAY.

Call `AskUserQuestion` with these 4 questions in a SINGLE call:

```json
{
  "questions": [
    {
      "question": "Which environment should the audit target?",
      "header": "Environment",
      "options": [
        {
          "label": "Production (Recommended)",
          "description": "All misconfigurations are real findings with appropriate severity"
        },
        {
          "label": "Staging",
          "description": "Configs should match prod; gaps = MEDIUM severity"
        },
        {
          "label": "Dev local",
          "description": "DEBUG=True, CORS *, .env local = normal. Listed as 'verify before deploy'"
        }
      ],
      "multiSelect": false
    },
    {
      "question": "What scope should the audit cover?",
      "header": "Scope",
      "options": [
        {
          "label": "Full audit (Recommended)",
          "description": "All 17 sections + automated layers 1-3 + LLM/AI + infra"
        },
        {
          "label": "Code only",
          "description": "Sections 3.1-3.15 (no LLM, no infra)"
        },
        {
          "label": "LLM/AI + Infra only",
          "description": "Sections 3.16-3.17 only"
        }
      ],
      "multiSelect": false
    },
    {
      "question": "What language should the report be written in?",
      "header": "Report lang",
      "options": [
        {
          "label": "Français (Recommended)",
          "description": "Rapport en français"
        },
        { "label": "English", "description": "Report in English" },
        { "label": "Español", "description": "Informe en español" }
      ],
      "multiSelect": false
    },
    {
      "question": "Does the project include LLM/AI and/or cloud infrastructure to audit?",
      "header": "Features",
      "options": [
        {
          "label": "LLM + Infra",
          "description": "Project uses LLM APIs (OpenAI, Claude...) AND has Docker/CI/CD/cloud infra"
        },
        {
          "label": "LLM only",
          "description": "Project uses LLM APIs but no infra to audit"
        },
        {
          "label": "Infra only",
          "description": "No LLM, but Docker/CI/CD/cloud infra to audit"
        },
        {
          "label": "Neither",
          "description": "No LLM, no infra — code-only audit"
        }
      ],
      "multiSelect": false
    }
  ]
}
```

**MANDATORY**: Copy the JSON structure above verbatim into your AskUserQuestion call. All 4 questions. No exceptions.

### Context adaptation

| Context           | Behavior                                                                                                                                |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| **Local dev**     | `DEBUG=True`, CORS `*`, `.env` secrets, HTTP, API docs = **normal**. Mention in "To verify before production" section, not as findings. |
| **Staging**       | Configs should be close to prod. Gaps = MEDIUM severity.                                                                                |
| **Production**    | Any misconfiguration = real finding with appropriate severity.                                                                          |
| **Not specified** | Treat as production (conservative).                                                                                                     |

---

## Phase 1 — Stack detection

```
Glob: package.json, pnpm-lock.yaml, yarn.lock             -> Node.js
Glob: pyproject.toml, requirements*.txt, Pipfile            -> Python
Glob: Dockerfile*, docker-compose*.yml, compose*.yml        -> Docker
Glob: next.config.*, nuxt.config.*, vite.config.*           -> Frontend framework
Glob: nest-cli.json, angular.json                           -> Backend framework
Glob: prisma/schema*, *.prisma                              -> Prisma ORM
Glob: .env*, .env.example                                   -> Environment variables
Glob: vercel.json, netlify.toml, fly.toml, render.yaml      -> Infra/deploy
Glob: .github/workflows/*.yml                               -> CI/CD GitHub Actions
Glob: k8s/, kubernetes/, helm/                               -> Kubernetes
Grep: "openai", "anthropic", "langchain", "llama"           -> LLM/AI
Grep: "livekit", "socket.io", "ws"                          -> WebSocket/RTC
Grep: "stripe", "paddle", "lemonsqueezy"                    -> Billing
```

Report the detected stack at the beginning of the report.

---

## Phase 2 — Automated pipeline (layers 1-3)

```bash
mkdir -p .security
```

### ABSOLUTE RULE — Report persistence

**Every scan MUST save its result in `.security/`**. One file per subproject per tool. These files are the source of truth for the final report and allow reworking results without re-running scans.

Naming: `.security/{tool}-{subproject}.json` (e.g., `pnpm-audit-backend-api.json`, `pip-audit-livekit-agent.json`)

### Layer 1 — Dependencies (known CVEs)

**Monorepo**: scan EACH subproject that has a lockfile, not just the root. Use `Glob` to find all `package.json`, `pnpm-lock.yaml`, `yarn.lock`, `pyproject.toml`, `requirements*.txt` in the tree.

**Node.js** — for each subproject with a lockfile:

```bash
# Repeat for each subproject (e.g., backend/api, web-app, back-office, mobile-app)
cd <subproject>

# Detect package manager and run audit
if [ -f "pnpm-lock.yaml" ]; then
  pnpm audit --json > ../.security/pnpm-audit-<name>.json 2>&1
elif [ -f "yarn.lock" ]; then
  yarn audit --json > ../.security/yarn-audit-<name>.json 2>&1
elif [ -f "package-lock.json" ]; then
  npm audit --json > ../.security/npm-audit-<name>.json 2>&1
fi
```

**Fallback if scan fails** (corrupted lockfile, missing tool, etc.):

1. If `pnpm audit` fails -> try `npm audit` in the same directory
2. If lockfile is corrupted -> note the issue in the report AND attempt audit without lockfile if possible
3. Always note in the JSON: `{"status": "failed", "reason": "<reason>", "fallback": "<what was attempted>"}`

**Python** — for each subproject with `pyproject.toml` or `requirements.txt`:

```bash
cd <subproject>
pip-audit --format=json -o ../.security/pip-audit-<name>.json 2>&1 \
  || echo '{"status": "skipped", "reason": "pip-audit not installed. Install: pip install pip-audit"}' > ../.security/pip-audit-<name>.json
```

If a tool is missing: note "Layer 1 partial" in the report, continue.

### Layer 2 — Filesystem (Trivy)

```bash
trivy fs --scanners vuln,secret,misconfig \
  --skip-dirs .next,node_modules,.git,dist,build,.turbo,__pycache__,.venv,venv \
  --format json -o .security/trivy-report.json . 2>&1 \
  || echo '{"status": "skipped", "reason": "trivy not installed. Install: brew install trivy / choco install trivy"}' > .security/trivy-report.json
```

### Layer 3 — Source code (Snyk SAST)

```bash
snyk test --json > .security/snyk-sca-report.json 2>&1 \
  || echo '{"status": "skipped", "reason": "snyk not installed. Install: npm i -g snyk && snyk auth"}' > .security/snyk-sca-report.json

snyk code test --json > .security/snyk-sast-report.json 2>&1 \
  || echo '{"status": "skipped", "reason": "snyk code not available. Enable in Settings > Snyk Code"}' > .security/snyk-sast-report.json
```

**Snyk Code fallback**: if Snyk Code returns 403 or is unavailable, try:

1. `semgrep scan --config auto --json -o .security/semgrep-report.json .` (if installed)
2. Otherwise note "Layer 3 SAST unavailable" and list the missing tool in the "Missing tools" section

### Layer 4 — AI reasoning (Phase 3 below)

That's you. Scanners find known CVEs and patterns. You find logic flaws, architecture issues, design problems, and LLM-specific threats.

---

## Phase 3 — Deep AI analysis

### Reference: OWASP Top 10 (2021)

| ID  | Category                      | Covered in section |
| --- | ----------------------------- | ------------------ |
| A01 | Broken Access Control         | 3.3, 3.4, 3.6      |
| A02 | Cryptographic Failures        | 3.7                |
| A03 | Injection                     | 3.5                |
| A04 | Insecure Design               | 3.8                |
| A05 | Security Misconfiguration     | 3.1, 3.9, 3.10     |
| A06 | Vulnerable Components         | Layers 1-3         |
| A07 | Auth Failures                 | 3.2                |
| A08 | Software & Data Integrity     | 3.13, 3.15         |
| A09 | Logging & Monitoring Failures | 3.14               |
| A10 | SSRF                          | 3.12               |

### Reference: OWASP LLM Top 10 (2025)

| ID    | Threat                           | Covered in section |
| ----- | -------------------------------- | ------------------ |
| LLM01 | Prompt Injection                 | 3.16               |
| LLM02 | Sensitive Information Disclosure | 3.16               |
| LLM03 | Supply Chain                     | 3.15               |
| LLM04 | Data and Model Poisoning         | 3.16               |
| LLM05 | Improper Output Handling         | 3.16               |
| LLM06 | Excessive Agency                 | 3.16               |
| LLM07 | System Prompt Leakage            | 3.16               |
| LLM08 | Vector and Embedding Weaknesses  | 3.16               |
| LLM09 | Misinformation                   | 3.16               |
| LLM10 | Unbounded Consumption            | 3.16               |

---

### 3.1 HTTP Security Headers [A05]

Search in: middleware (Next.js `middleware.ts`, Express, Fastify, NestJS), `next.config.*`, `vercel.json`, `nginx.conf`, `headers()`

- [ ] `X-Frame-Options: DENY` — anti-clickjacking (CWE-1021)
- [ ] `Content-Security-Policy` — allowed sources (CWE-79)
- [ ] `X-Content-Type-Options: nosniff` (CWE-16)
- [ ] `Strict-Transport-Security` — HSTS with `max-age >= 31536000` (CWE-319)
- [ ] `Referrer-Policy: strict-origin-when-cross-origin` (CWE-200)
- [ ] `Permissions-Policy` — restrict camera, microphone, geolocation
- [ ] `Cache-Control: no-store` on API responses with sensitive data (CWE-524)
- [ ] `X-DNS-Prefetch-Control: off` on sensitive pages

### 3.2 Authentication [A07]

- [ ] JWT validated server-side on every protected endpoint — not just client (CWE-287)
- [ ] Token `exp` claim present and reasonable (< 24h for access tokens) (CWE-613)
- [ ] Refresh tokens with rotation and revocation
- [ ] No hardcoded secrets in source code (CWE-798)
- [ ] No secrets in git history (verify with command)
- [ ] Brute-force protection / rate limiting on login and register (CWE-307)
- [ ] Auth cookies: `HttpOnly`, `Secure`, `SameSite=Lax` (CWE-614)
- [ ] Logout effectively invalidates token/session (CWE-613)
- [ ] No session fixation (CWE-384)
- [ ] MFA available for admin/sensitive accounts
- [ ] Password policy: 8+ chars, not in compromised password lists

### 3.3 CSRF [A01]

- [ ] CSRF tokens on sensitive POST forms (CWE-352)
- [ ] OR: `SameSite=Lax/Strict` cookies
- [ ] OR: server-side `Origin` header verification
- [ ] Double-submit cookie pattern if SPA
- [ ] State parameter in OAuth flows

### 3.4 Open Redirect [A01]

- [ ] `redirect`, `next`, `return_url`, `callback` params validated server-side (CWE-601)
- [ ] Whitelist of allowed prefixes (no bypassable regex)
- [ ] Block dangerous schemes: `javascript:`, `data:`, `//evil.com`

### 3.5 Injection [A03]

- [ ] Parameterized SQL queries — no string concatenation (CWE-89)
- [ ] ORM used correctly (Prisma `$queryRaw` with `Prisma.sql`, not template literals)
- [ ] Column whitelist for dynamic ORDER BY, SELECT
- [ ] React escapes by default — check exceptions (CWE-79)
- [ ] No `dangerouslySetInnerHTML` without DOMPurify or equivalent
- [ ] No `eval()`, `Function()`, `exec()` with user input (CWE-94)
- [ ] No server-side template injection (CWE-1336)
- [ ] No path traversal in uploads or file reads (CWE-22)
- [ ] No command injection via `child_process.exec`, `subprocess.run(shell=True)` (CWE-78)
- [ ] NoSQL injection: no unfiltered `$where`, `$regex` (if MongoDB)
- [ ] GraphQL: depth limiting and query complexity if applicable

### 3.6 Access Control / IDOR [A01]

- [ ] Every DB query filters by `user_id` / `org_id` from JWT — not from client params (CWE-639)
- [ ] Cannot access another user's/tenant's data
- [ ] Admin endpoints protected by separate role/guard (CWE-269)
- [ ] Specific rate limiting on admin and critical endpoints
- [ ] No privilege escalation via role/plan manipulation (CWE-862)
- [ ] Multi-tenant isolation verified — a tenant never sees another's data (CWE-284)
- [ ] ID enumeration: UUIDs vs sequential IDs (CWE-200)
- [ ] Permission checks on destructive operations (DELETE, UPDATE on others' resources)

### 3.7 Secrets & Cryptography [A02]

**STRICT RULE — 3 mandatory checks before any finding:**

1. **`.gitignore`**: `grep -n '.env' .gitignore` — if present, local `.env` = normal
2. **Git history**: `git log --all -p -- '*.env' '*.key' '*.pem' '*.secret'` — empty = no finding
3. **Context**: local `.env` in dev = standard pattern, not a finding

NEVER report "committed/exposed secrets" without concrete proof.

- [ ] `.env` in `.gitignore` (CWE-798)
- [ ] Clean git history (command above)
- [ ] API keys not exposed in frontend (except public keys like Clerk publishable key)
- [ ] `NEXT_PUBLIC_*` variables don't contain server secrets
- [ ] Constant-time secret comparison — `crypto.timingSafeEqual` or `hmac.compare_digest` (CWE-208)
- [ ] Password hashing: bcrypt/argon2/scrypt — not MD5/SHA1/SHA256 alone (CWE-916)
- [ ] JWT signed with strong algo (RS256, ES256) — not `none`, not HS256 with weak secret (CWE-347)
- [ ] No private keys in the repo
- [ ] Production secrets in a vault (AWS SSM, Doppler, Vault) — not in `.env` on the server

### 3.8 Paywall / Billing / Rate Limiting [A04]

- [ ] Limits (sessions, messages, API calls) verified server-side (CWE-770)
- [ ] Subscription status checked in DB — not from a client token/cookie
- [ ] Stripe/Paddle webhooks with signature verification (CWE-345)
- [ ] No endpoint bypassing billing verification
- [ ] Race conditions: double-submit on session/payment creation (CWE-362)
- [ ] Global rate limiting present (express-rate-limit, @nestjs/throttler, etc.)
- [ ] Rate limiting per critical endpoint (login, register, password reset, API keys)
- [ ] Rate limiting per IP AND per user (attacker with valid token)
- [ ] Missing rate limiting = HIGH severity minimum

### 3.9 CORS [A05]

- [ ] `allow_origins` restricted to known domains — not `*` in prod (CWE-942)
- [ ] `allow_methods`: not `["*"]`
- [ ] `allow_headers`: restricted to necessary headers
- [ ] `allow_credentials=True` only with specific origins (not `*`)
- [ ] No Origin reflection (returning request `Origin` as `Access-Control-Allow-Origin`)
- [ ] Reasonable preflight cache (`Access-Control-Max-Age`)

### 3.10 Files & Configuration [A05]

- [ ] `robots.txt` present — blocks /app, /api, /admin, /internal
- [ ] No sensitive files in repo (`.sqlite`, `*.sql`, `*.dump`, `*.log`, `pgdata/`)
- [ ] Multi-stage Dockerfile — no secrets in intermediate layers
- [ ] API docs (`/docs`, `/swagger`, `/graphql`) disabled in production
- [ ] No stack traces exposed in production (CWE-209)
- [ ] No `DEBUG=True` or equivalent in production
- [ ] Source maps disabled in production (`productionBrowserSourceMaps: false`)
- [ ] `.env.example` contains only placeholders, not real values

### 3.11 WebSocket / WebRTC Security [A07, A04]

(If Socket.IO, ws, LiveKit, etc. detected)

- [ ] Auth token verified at handshake BEFORE `accept()` (CWE-287)
- [ ] Token re-verified periodically (not just at connection)
- [ ] Rate limiting per message and per connection (CWE-770)
- [ ] Max message size configured
- [ ] Validation that session/room belongs to user (CWE-639)
- [ ] Origin validation on WebSocket handshake
- [ ] No broadcast of sensitive data to all clients
- [ ] Clean disconnection on token expiry

### 3.12 SSRF [A10]

- [ ] No `fetch`/`axios`/`requests` to user-supplied URLs (CWE-918)
- [ ] If necessary: strict domain whitelist
- [ ] Internal IP blocking: `127.0.0.1`, `localhost`, `169.254.x.x`, `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`, `[::1]`
- [ ] Scheme blocking: `file://`, `gopher://`, `dict://`
- [ ] DNS rebinding: server-side DNS resolution before fetch

### 3.13 Data Integrity [A08]

- [ ] Incoming webhooks with signature verification (Clerk, Stripe, etc.)
- [ ] No untrusted deserialization: `JSON.parse` ok, `eval`/`pickle.loads` no (CWE-502)
- [ ] All inputs validated at boundaries (DTOs, Zod schemas, class-validator) (CWE-20)
- [ ] SRI (`integrity=`) on external CDN scripts (CWE-353)
- [ ] No mixed HTTP/HTTPS content

### 3.14 Logging & Monitoring [A09]

- [ ] Failed auth logged with IP, timestamp, user_agent (CWE-778)
- [ ] Admin access logged with target and action
- [ ] 500 errors logged with context (no stack trace in prod, no PII in logs)
- [ ] No secrets/tokens in logs (CWE-532)
- [ ] Alerting on suspicious patterns (5+ login fails, admin access off-hours, etc.)
- [ ] Log retention policy defined
- [ ] Log access restricted

### 3.15 Supply Chain & CI/CD [A08]

- [ ] Lockfile present and committed (CWE-829)
- [ ] GitHub Actions: no `pull_request_target` with fork checkout (code injection)
- [ ] Actions pinned by hash (`actions/checkout@abc123`), not just tag
- [ ] No unpinned `npm install` / `pip install` in CI
- [ ] `preinstall`/`postinstall` scripts reviewed in deps
- [ ] Docker images: specific tags (`node:20-alpine`), not `:latest`
- [ ] CI/CD secrets not in logs (masked in GitHub Actions)
- [ ] Branch protection on main/master (require reviews, no force push)
- [ ] Dependabot or Renovate configured for security updates

---

### 3.16 LLM / AI Security [OWASP LLM Top 10]

**Section specific to projects using LLMs (OpenAI, Claude, Gemini, Mistral, etc.)**

If no LLM detected, note "N/A — no LLM component detected" and skip.

#### LLM01 — Prompt Injection

- [ ] User input NEVER concatenated directly into a system prompt (CWE-74)
- [ ] Clear separation between system prompt (dev-controlled) and user message (user input)
- [ ] User input sanitized before prompt injection (control characters, delimiters)
- [ ] Indirect prompt injection: external content (web, DB, files) treated as untrusted
- [ ] No pattern `f"You are a {role}. The user says: {user_input}"` without protection

Search: `Grep: "system.*message|role.*system|SystemMessage|system_prompt"` then verify how `user_input` is integrated.

#### LLM02 — Sensitive Information Disclosure

- [ ] System prompt not returned in API response to client
- [ ] No PII in prompts (names, emails, numbers) unless necessary and consented
- [ ] Conversation logs: PII masked or absent
- [ ] LLM responses filtered before returning to client (no internal context leakage)
- [ ] Conversation history: access restricted to owner

#### LLM05 — Improper Output Handling

- [ ] LLM output NEVER inserted into HTML without escaping (CWE-79)
- [ ] LLM output NEVER executed as code (`eval`, `exec`, `Function()`)
- [ ] LLM output NEVER used in SQL/DB query without parameterization
- [ ] LLM output NEVER used as file path without validation
- [ ] If markdown rendered: sanitize generated HTML (DOMPurify)

#### LLM06 — Excessive Agency

- [ ] LLM has no direct write access to DB without human validation
- [ ] Function calling / tool use: each tool has limited permissions
- [ ] Destructive actions (delete, payment, email): human confirmation required
- [ ] No `shell=True` or equivalent in LLM tools

#### LLM07 — System Prompt Leakage

- [ ] System prompt stored server-side — never sent to frontend
- [ ] API endpoint does not return system prompt in response
- [ ] No pattern where client sends system prompt to server (server owns it)
- [ ] Protection against "repeat your instructions": instruction in system prompt + output filter

Search: `Grep: "system.*prompt|SYSTEM_PROMPT|systemMessage"` — verify the flow.

#### LLM10 — Unbounded Consumption

- [ ] `max_tokens` set on every LLM API call
- [ ] Timeout on LLM calls (no infinite wait)
- [ ] Per-user rate limiting on LLM endpoints (CWE-770)
- [ ] Budget/quota per organization or per user
- [ ] LLM API cost monitoring (alerts on overrun)
- [ ] Streaming: timeout and max response size

#### LLM — API Key Security

- [ ] LLM API keys (OpenAI, Anthropic, etc.) in environment variables, not in code
- [ ] Server keys: NEVER exposed to frontend (no `NEXT_PUBLIC_OPENAI_KEY`)
- [ ] Key rotation documented
- [ ] Minimal permissions on keys (if provider supports it)
- [ ] Abnormal usage monitoring (sudden spike = likely leak)

---

### 3.17 Infrastructure [A05, A08]

#### Docker

- [ ] Multi-stage Dockerfile — build and runtime separated
- [ ] No `RUN` with plaintext secrets (use `--mount=type=secret` or build args)
- [ ] Non-root user in container (`USER node`, `USER appuser`)
- [ ] `.dockerignore` present — excludes `.env`, `.git`, `node_modules`
- [ ] Specific base image (`node:20-alpine`, not `node:latest`)
- [ ] No `apt-get install` without `--no-install-recommends`
- [ ] `HEALTHCHECK` defined

#### Docker Compose

- [ ] No unnecessarily exposed ports on `0.0.0.0` (prefer `127.0.0.1:port:port`)
- [ ] Volumes: no bind mount of `/` or sensitive directories
- [ ] No `privileged: true` unless absolutely necessary
- [ ] Secrets via `secrets:` or env_file — not plaintext in compose

#### CI/CD (GitHub Actions)

- [ ] `pull_request_target`: NEVER with `actions/checkout` of fork PR (code injection)
- [ ] Third-party actions pinned by SHA (`uses: actions/checkout@<sha>`)
- [ ] Secrets not in outputs/logs — `add-mask` if necessary
- [ ] `GITHUB_TOKEN` minimal permissions (`permissions: contents: read`)
- [ ] No `npm publish` or `docker push` without branch verification
- [ ] Environments with approval for prod deployments

#### Database

- [ ] Connection strings in env vars, not in code
- [ ] SSL/TLS enabled on DB connections in prod
- [ ] DB user with minimal permissions (no `SUPERUSER`)
- [ ] Migrations reviewed: no accidental `DROP`, no sensitive data in migrations
- [ ] Backups configured and tested

#### Cloud / Deploy

- [ ] Sensitive environment variables marked as "secret" in provider
- [ ] HTTPS enforced (HTTP -> HTTPS redirect)
- [ ] Security headers configured at reverse proxy/CDN level
- [ ] No wildcard DNS pointing to non-existent resources (subdomain takeover)

---

## Phase 4 — Synthesis and report

### Reading automated reports

Read ALL JSON files generated in `.security/`:

```bash
ls .security/*.json
```

Then read each file individually. **Do not summarize numbers from agent memory** — re-read the JSONs to extract exact data.

```bash
cat .security/pnpm-audit-*.json 2>/dev/null
cat .security/yarn-audit-*.json 2>/dev/null
cat .security/npm-audit-*.json 2>/dev/null
cat .security/pip-audit-*.json 2>/dev/null
cat .security/trivy-report.json 2>/dev/null
cat .security/snyk-sca-report.json 2>/dev/null
cat .security/snyk-sast-report.json 2>/dev/null
cat .security/semgrep-report.json 2>/dev/null
```

**ABSOLUTE RULE**: every CRITICAL and HIGH vulnerability from every layer MUST appear individually in the final report. No "53 high" without listing them. Deduplicate across layers (same CVE found by pnpm audit AND Trivy = single finding).

### Priority x Difficulty matrix

Every finding MUST be evaluated on two axes:

**Impact** (consequence if exploited):

- CRITICAL: Total compromise, data breach, admin access, RCE
- HIGH: Unauthorized access to user data, auth bypass, session theft
- MEDIUM: Limited information disclosure, partial DoS, feature bypass
- LOW: Informational, missing best practice, theoretical risk

**Fix difficulty**:

- Easy (< 1h): Adding a header, config change, adding an existing guard
- Medium (1-4h): Refactoring an endpoint, adding rate limiting, sanitization
- Hard (1-3d): Auth flow redesign, crypto migration, multi-tenant restructuring
- Complex (> 3d): Architecture change, data migration, new system

**Recommended fix order**:

1. CRITICAL + Easy -> fix IMMEDIATELY (high-impact quick wins)
2. CRITICAL + Medium/Hard -> fix within 48h
3. HIGH + Easy -> fix this week
4. HIGH + Medium -> plan for current sprint
5. MEDIUM + Easy -> next iteration
6. The rest -> security backlog

---

### Final report format

**The report MUST be written in the language chosen by the user in Phase 0.** If no language was specified, use the same language the user spoke in during the conversation.

Generate in `.security/report-{uuid}-YYYY-MM-DD.md`:

```markdown
# Security Audit Report — [Project name]

**Date**: YYYY-MM-DD
**Auditor**: SecAudit — Claude Code Security Pipeline
**Environment**: [dev / staging / production]
**Detected stack**: [list]

---

## Executive summary

[2-3 sentences. Overall state. Major risks identified. Project strengths.]

**Overall score: X/10**

---

## Global summary — N total vulnerabilities detected

| Metric                                                   | Count |
| -------------------------------------------------------- | ----- |
| Node.js dependency vulnerabilities (pnpm/yarn/npm audit) | X     |
| Python dependency vulnerabilities (pip-audit)            | X     |
| Filesystem vulnerabilities (Trivy)                       | X     |
| Exposed secrets (Trivy)                                  | X     |
| Infrastructure misconfigurations (Trivy)                 | X     |
| SAST findings (Snyk Code / Semgrep)                      | X     |
| AI analysis findings (Claude)                            | X     |
| **TOTAL**                                                | **N** |

### Severity breakdown (AI findings — Layer 4)

| Severity | Count | Key examples |
| -------- | ----- | ------------ |
| CRITICAL | X     | ...          |
| HIGH     | X     | ...          |
| MEDIUM   | X     | ...          |
| LOW      | X     | ...          |

### Top vulnerable packages (dependencies)

| Package | Vulns | Subproject | Main risk |
| ------- | ----- | ---------- | --------- |
| ...     | ...   | ...        | ...       |

---

## Scores by category

| Category                      | Score | Justification |
| ----------------------------- | ----- | ------------- |
| A01 Broken Access Control     | X/10  | ...           |
| A02 Cryptographic Failures    | X/10  | ...           |
| A03 Injection                 | X/10  | ...           |
| A04 Insecure Design           | X/10  | ...           |
| A05 Security Misconfiguration | X/10  | ...           |
| A06 Vulnerable Components     | X/10  | ...           |
| A07 Auth Failures             | X/10  | ...           |
| A08 Software & Data Integrity | X/10  | ...           |
| A09 Logging & Monitoring      | X/10  | ...           |
| A10 SSRF                      | X/10  | ...           |
| LLM Security                  | X/10  | ...           |
| Infrastructure                | X/10  | ...           |

---

## Scan coverage

| Layer           | Tool   | Status       | Findings |
| --------------- | ------ | ------------ | -------- |
| 1 — Deps        | [tool] | OK / Skipped | ...      |
| 2 — Filesystem  | Trivy  | OK / Skipped | ...      |
| 3 — Source code | Snyk   | OK / Skipped | ...      |
| 4 — AI          | Claude | OK           | ...      |

---

## Remediation matrix — Overview
```

                    EASY          MEDIUM        HARD           COMPLEX

CRITICAL | [#1, #3] | [#7] | [#12] | |
HIGH | [#2, #5] | [#8, #9] | | |
MEDIUM | [#4] | [#10, #11] | [#13] | |
LOW | [#6] | | | |

```

Fix priority: top-left -> bottom-right.

---

## Layers 1-3 — Automated scan findings

**RULE**: this section is MANDATORY and must be filled BEFORE the "AI Findings" section. It is the exhaustive listing of vulnerabilities found by automated tools.

### Dependencies — CRITICAL and HIGH (individual listing)

List EACH CRITICAL and HIGH vulnerability found by pnpm/yarn/npm audit and pip-audit, by subproject:

#### [Subproject name] ([tool])

| # | Package | Version | CVE / Advisory | Severity | Description | Fix available |
|---|---------|---------|----------------|----------|-------------|---------------|
| D1 | ... | ... | ... | CRITICAL | ... | ... |
| D2 | ... | ... | ... | HIGH | ... | ... |

*(Repeat for each scanned subproject)*

### Dependencies — MEDIUM and LOW summary

| Subproject | Tool | Medium | Low | Total |
|------------|------|--------|-----|-------|
| ... | ... | X | Y | Z |

### Trivy — Detected secrets (individual listing CRITICAL/HIGH)

| # | Secret type | Severity | File:line | Action |
|---|-------------|----------|-----------|--------|
| T1 | ... | ... | ... | ... |

### Trivy — Misconfigurations (individual listing HIGH/MEDIUM)

| # | Rule ID | Severity | File:line | Description | Fix |
|---|---------|----------|-----------|-------------|-----|
| M1 | ... | ... | ... | ... | ... |

### Trivy / Snyk — LOW and informational summary

| Source | Low | Informational | Detail |
|--------|-----|---------------|--------|
| Trivy secrets | X | - | Public keys, dev tokens |
| Trivy misconfig | X | Y | Non-blocking best practices |
| Snyk SCA | X | Y | ... |

### Snyk SAST (or Semgrep) — HIGH/MEDIUM findings

| # | Rule | Severity | File:line | Description | Fix |
|---|------|----------|-----------|-------------|-----|
| S1 | ... | ... | ... | ... | ... |

*(If SAST unavailable, note "Layer 3 SAST: unavailable — see Missing tools section")*

---

## Layer 4 — AI findings (deep analysis)

This section contains AI analysis findings (layer 4): logic flaws, architecture issues, design problems, and LLM-specific threats that automated scanners cannot detect.

### CRITICAL

| # | Vulnerability | OWASP | CWE | File:line | Difficulty | Fix |
|---|---------------|-------|-----|-----------|------------|-----|

For each CRITICAL and HIGH finding, provide:
- Precise description of the problem
- Evidence (code excerpt, command output)
- Exploitation scenario (how an attacker would use it)
- Proposed fix code

### HIGH

| # | Vulnerability | OWASP | CWE | File:line | Difficulty | Fix |
|---|---------------|-------|-----|-----------|------------|-----|

### MEDIUM

| # | Vulnerability | OWASP | CWE | File:line | Difficulty | Fix |
|---|---------------|-------|-----|-----------|------------|-----|

### LOW / Informational

| # | Observation | Ref | File:line | Recommendation |
|---|-------------|-----|-----------|----------------|

### To verify before production

(Section present only if context = dev or staging)

| # | Element | Expected status in prod | File |
|---|---------|------------------------|------|

---

## Positive findings

[List identified good practices, with OWASP reference. Acknowledge well-done work.]

---

## Recommended fix plan

| Order | Finding | Action | Difficulty | Category |
|-------|---------|--------|------------|----------|
| 1 | #X | [concrete action] | Easy | CRITICAL |
| 2 | #Y | ... | ... | ... |

---

## Missing tools

| Tool | Installation | Value |
|------|-------------|-------|
| trivy | `choco install trivy` | Secrets, Docker/K8s misconfigs |
| snyk | `npm i -g snyk` | Source code SAST |
| semgrep | `pip install semgrep` | Open-source SAST (Snyk Code fallback) |
| pip-audit | `pip install pip-audit` | Python CVEs |

---

## Disclaimer

This report was generated by **SecAudit** (Claude Code) and is an **audit aid**, not a certified professional audit.
Findings must be **reviewed and validated** by a developer or security expert before corrective action.
Some results may be false positives. Do not share this report without prior review.
```

---

## Execution instructions

1. **Phase 0**: Scoping via `AskUserQuestion` (including report language)
2. **Phase 1**: Stack detection with `Glob` + `Grep`
3. **Phase 2**: Layers 1-3 automated — graceful fallback
4. **Phase 3**: Full AI analysis — read EACH relevant file in full, no skimming
5. **Phase 4**: Consolidate, deduplicate, generate report in chosen language

### Absolute rules

- **Every finding proven** — file, line, evidence. No speculation.
- **Verify before reporting**: `.gitignore`, git history, usage context
- **Never confuse** "present locally" and "exposed/committed"
- **Doubt = LOW**, never CRITICAL without proof
- **Severity adapted to context** — dev ≠ staging ≠ prod
- **Good practices acknowledged** — an audit that only lists problems is incomplete
- **Priority x difficulty matrix** mandatory for each finding

### Execution strategy — Sequential scan, incremental report

**IMPORTANT**: Do NOT launch all agents in parallel. Work sequentially, building the report incrementally after each step. This avoids missing findings, ensures completeness, and allows deduplication at the end.

#### Step 1 — Create the report skeleton

Create `.security/report-{uuid}-YYYY-MM-DD.md` with the report template (header, empty sections). This file will be progressively filled throughout the audit.

#### Step 2 — Layer 1: Dependency audit (sequential, per subproject)

For EACH subproject detected in Phase 1:

1. Detect package manager (pnpm/yarn/npm for Node.js, pip-audit for Python)
2. Run audit command, save JSON to `.security/deps-{subproject}.json`
3. Parse the JSON, extract CRITICAL/HIGH/MEDIUM/LOW counts
4. **Immediately write** findings into the report's "Layers 1-3" section
5. Move to next subproject

**Checklist** — do NOT skip any:

- All `package.json` directories with lockfiles → Node.js audit
- All `pyproject.toml` / `requirements.txt` directories → pip-audit
- Verify each JSON file exists and is valid before moving on

#### Step 3 — Layer 2: Trivy filesystem scan

1. Run Trivy on the whole repo, save to `.security/trivy-report.json`
2. Parse: extract vulns by severity, secrets (CRITICAL first), misconfigs
3. **Immediately write** findings into the report (secrets table, misconfigs table, vuln counts)

#### Step 4 — Layer 3: SAST (Snyk Code → Semgrep fallback)

1. Run Snyk Code (or Semgrep if unavailable), save to `.security/snyk-sast-report.json`
2. Run Snyk SCA per subproject if available, save JSONs
3. Parse and **immediately write** error/warning findings into the report

#### Step 5 — Layer 4: AI deep analysis (can use parallel agents here)

Now that all automated scan data is written in the report, launch AI analysis. You MAY use up to 3 parallel agents here since they only READ code (no file conflicts):

- Agent A: Sections 3.1-3.7 (headers, auth, CSRF, redirect, injection, IDOR, secrets)
- Agent B: Sections 3.8-3.15 (billing, CORS, config, WS, SSRF, integrity, logging, CI/CD)
- Agent C: Section 3.16 (LLM/AI) + Section 3.17 (infra)

After agents return, **write each agent's findings** into the report's "Layer 4" section.

#### Step 6 — Final pass (deduplication + global summary)

After ALL sections are written:

1. Re-read the full report
2. **Deduplicate**: same CVE found by multiple tools = single finding, note sources
3. **Compute the global summary table** (total count per source, severity breakdown, top packages) — write it at the TOP of the report, right after the executive summary
4. Write the executive summary and category scores (now that you have the full picture)
5. Write the recommended fix plan (ordered by priority x difficulty)
6. Final review for coherence, numbering, cross-references

**The global summary table MUST appear immediately after the executive summary and score, BEFORE the category scores. The reader should see the total vulnerability count within the first 30 lines of the report.**

#### Step 7 — Completeness check (mandatory)

Before delivering the report, run this checklist. For each item, verify it was done. If NOT done, either do it now or explain WHY it was skipped in the report.

**Scans completeness:**

- [ ] Every subproject with a `package.json` + lockfile was audited (pnpm/yarn/npm audit)
- [ ] Every subproject with a `pyproject.toml` or `requirements.txt` was audited (pip-audit)
- [ ] Trivy filesystem scan was run and JSON saved
- [ ] Snyk Code (or Semgrep fallback) was run and JSON saved
- [ ] ALL JSON files in `.security/` are listed in the report's "Scan coverage" table
- [ ] If a scan was skipped, the reason is documented in the report

**Report completeness:**

- [ ] Global summary table is present at the top (total vuln count, severity breakdown, top packages)
- [ ] Every CRITICAL and HIGH vuln from automated scans is individually listed (not just counters)
- [ ] Every CRITICAL and HIGH AI finding has: file:line, evidence, exploitation scenario, fix
- [ ] MEDIUM and LOW findings are at least listed in a table with file references
- [ ] Positive findings section is filled (not empty)
- [ ] Recommended fix plan is present and ordered by priority x difficulty
- [ ] Category scores are filled for all 12 categories
- [ ] Missing tools section is filled if any tool was unavailable

**No findings lost:**

- [ ] Count AI findings from all agents: Agent A returned N, Agent B returned M, Agent C returned P → total must equal N+M+P in the report (after dedup)
- [ ] If any finding was removed as duplicate, note "deduplicated with #X" in the dedup log

Print this checklist at the end of the conversation with [x] or [ ] status. If any box is unchecked, explain why.

#### Why sequential?

- Parallel agents can't write to the same report file → consolidation errors
- Automated scans (steps 2-4) inform AI analysis (step 5) — agents can reference scan results
- Incremental writing prevents "lost findings" — if context runs out, partial report is still useful
- The final pass catches duplicates and ensures consistency

---

_Skill created by [Tom Landes](https://www.linkedin.com/in/tlandes-dev/) & Claude_
