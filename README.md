# SecAudit — AI-Powered Security Audit Skill for Claude Code

> A 4-layer security pipeline that combines automated scanners with AI reasoning to find what tools alone can't see.

**SecAudit** is a Claude Code custom skill that performs comprehensive security audits on any Node.js or Python project. It runs dependency scanners, filesystem analysis, SAST tools, then applies deep AI reasoning against the OWASP Top 10 — including **AI/LLM-specific threats** and **infrastructure misconfigurations**.

Every finding comes with an **OWASP/CWE mapping**, **exact file:line reference**, a **priority x difficulty matrix**, and a **concrete fix with code**.

---

## The 4-Layer Pipeline

```
┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌──────────────────┐
│  Layer 1    │   │  Layer 2    │   │  Layer 3    │   │    Layer 4       │
│ DEPENDENCIES│──>│ FILESYSTEM  │──>│ SOURCE CODE │──>│  AI REASONING    │
│             │   │             │   │             │   │                  │
│ pnpm audit  │   │   Trivy     │   │   Snyk      │   │ OWASP checklist  │
│ npm audit   │   │             │   │   SAST      │   │ LLM threats      │
│ pip-audit   │   │ secrets     │   │             │   │ Infra review     │
│             │   │ misconfigs  │   │ your code   │   │ Business logic   │
│ Known CVEs  │   │ Docker/K8s  │   │ injections  │   │ Access control   │
└─────────────┘   └─────────────┘   └─────────────┘   └──────────────────┘
     Each layer catches what the previous one can't see.
```

### What each layer finds

| Layer            | Tool               | Catches                                                                                | Misses                      |
| ---------------- | ------------------ | -------------------------------------------------------------------------------------- | --------------------------- |
| 1 — Dependencies | pnpm/npm/pip audit | Known CVEs in packages                                                                 | 0-days, logic bugs          |
| 2 — Filesystem   | Trivy              | Hardcoded secrets, Docker misconfigs, K8s issues                                       | Context-dependent vulns     |
| 3 — Source Code  | Snyk Code (SAST)   | Injection patterns, unsafe code                                                        | Business logic, auth design |
| 4 — AI Reasoning | Claude             | Auth bypass, IDOR, tenant isolation, LLM injection, rate limiting gaps, billing bypass | Nothing is perfect          |

---

## What makes SecAudit different

- **Context-aware severity** — A `DEBUG=True` in dev is informational, in prod it's critical. You tell it your environment, it adapts.
- **LLM/AI threat coverage** — Prompt injection, data exfiltration via model, PII in training data, token leakage. Built for AI-native projects.
- **Infrastructure audit** — Docker, CI/CD, cloud config, deployment files. Not just code.
- **Priority x Difficulty matrix** — Every finding rated on impact AND effort to fix. Know what to tackle first.
- **Proof-based findings only** — No "this might be a problem." Every finding has a file, line number, and evidence.
- **Graceful degradation** — Works without Trivy or Snyk installed. Uses what's available, reports what's missing.
- **Recognizes good practices** — A report that only lists problems is incomplete.

---

## Quick Start

### 1. Install the skill

Copy `security-audit.md` into your Claude Code commands directory:

**Global (all projects):**

```bash
# macOS/Linux
cp security-audit.md ~/.claude/commands/security-audit.md

# Windows
copy security-audit.md %USERPROFILE%\.claude\commands\security-audit.md
```

**Project-specific:**

```bash
cp security-audit.md .claude/commands/security-audit.md
```

### 2. (Optional) Install scanning tools

SecAudit works without these, but they add depth:

```bash
# Trivy — filesystem scanner (secrets, Docker misconfigs)
# macOS
brew install trivy
# Windows
choco install trivy
# Linux
sudo apt install trivy

# Snyk — SAST scanner (code analysis)
npm install -g snyk
snyk auth

# pip-audit — Python dependency scanner
pip install pip-audit
```

### 3. Run it

In Claude Code, type:

```
/security-audit /path/to/your/project
```

Or simply:

```
/security-audit .
```

---

## Output

SecAudit generates a structured report in `.security/report-YYYY-MM-DD.md` containing:

- **Executive summary** with global score out of 10
- **OWASP category scores** breakdown
- **Findings table** sorted by severity (Critical → High → Medium → Low)
- **Priority x Difficulty matrix** for remediation planning
- **Dependency CVE report** from automated scanners
- **Positive findings** — good practices already in place
- **Concrete remediation plan** with effort estimates
- **Missing tools advisory** if scanners weren't available

### Example findings table

| #   | Vulnerability                               | OWASP  | CWE     | File:Line             | Impact   | Difficulty   | Fix                                 |
| --- | ------------------------------------------- | ------ | ------- | --------------------- | -------- | ------------ | ----------------------------------- |
| 1   | No rate limiting on /api/auth/login         | A07    | CWE-307 | auth.controller.ts:42 | HIGH     | Easy (1h)    | Add express-rate-limit middleware   |
| 2   | IDOR on GET /users/:id — no ownership check | A01    | CWE-639 | user.service.ts:67    | CRITICAL | Medium (2h)  | Filter by JWT user_id               |
| 3   | System prompt exposed in API response       | LLM-01 | —       | chat.service.ts:23    | HIGH     | Easy (30min) | Strip system messages from response |

---

## Coverage

### OWASP Top 10 (2021) — Full coverage

| ID  | Category                  | Checks                                                                |
| --- | ------------------------- | --------------------------------------------------------------------- |
| A01 | Broken Access Control     | IDOR, privilege escalation, tenant isolation, open redirect, CSRF     |
| A02 | Cryptographic Failures    | Secrets exposure, weak hashing, JWT config, key management            |
| A03 | Injection                 | SQLi, XSS, command injection, template injection, path traversal      |
| A04 | Insecure Design           | Rate limiting, business logic bypass, billing bypass, race conditions |
| A05 | Security Misconfiguration | Headers, CORS, debug mode, API docs exposure, stack traces            |
| A06 | Vulnerable Components     | Known CVEs via 3 independent scanners                                 |
| A07 | Auth Failures             | Brute force, session fixation, token expiration, cookie flags         |
| A08 | Software & Data Integrity | Webhook signatures, SRI, supply chain, CI/CD                          |
| A09 | Logging & Monitoring      | Audit trails, error logging, alerting                                 |
| A10 | SSRF                      | URL validation, internal network access, allowlists                   |

### AI/LLM Security — OWASP LLM Top 10

| ID     | Threat                    | What SecAudit checks                                        |
| ------ | ------------------------- | ----------------------------------------------------------- |
| LLM-01 | Prompt Injection          | User input concatenated into prompts without sanitization   |
| LLM-02 | Insecure Output Handling  | LLM output rendered as HTML/executed without escaping       |
| LLM-03 | Training Data Poisoning   | Unvalidated data sources feeding fine-tuning pipelines      |
| LLM-06 | Sensitive Info Disclosure | PII/secrets in prompts, system prompts leaked in responses  |
| LLM-07 | Insecure Plugin Design    | Tool/function calling without input validation              |
| LLM-08 | Excessive Agency          | LLM with direct DB/filesystem/API access without guardrails |
| LLM-09 | Overreliance              | No human-in-the-loop for critical actions                   |
| LLM-10 | Model Theft               | API keys for model providers exposed, no usage limits       |

### Infrastructure

| Area         | What SecAudit checks                                                |
| ------------ | ------------------------------------------------------------------- |
| Docker       | Multi-stage builds, secrets in layers, base image CVEs, root user   |
| CI/CD        | GitHub Actions security, pull_request_target risks, secret handling |
| Cloud config | Vercel/Netlify/Fly.toml misconfigs, exposed env vars                |
| Database     | Connection string exposure, migration safety, backup config         |

---

## Supported Stacks

| Stack                   | Dependency Scanner    | Framework Detection                           |
| ----------------------- | --------------------- | --------------------------------------------- |
| Node.js (pnpm/npm/yarn) | pnpm audit, npm audit | Next.js, NestJS, Express, Fastify, Nuxt, Vite |
| Python (pip/poetry)     | pip-audit             | FastAPI, Django, Flask                        |
| Docker                  | Trivy                 | Dockerfile, docker-compose                    |
| Any                     | Snyk, Trivy           | Auto-detected                                 |

---

## Philosophy

1. **Every finding must be proven.** No "this could be a problem" — file, line, evidence, or it doesn't make the report.
2. **Context matters.** Dev environments have different standards than production.
3. **Actionable over exhaustive.** A 200-item report with no prioritization is useless. Priority x difficulty tells you what to fix first.
4. **Recognize good work.** Security audits that only list problems demoralize teams. Good practices get called out too.
5. **Tools + reasoning > tools alone.** Scanners find known patterns. AI finds the logic bugs that matter most.

---

## License

MIT — use it, fork it, improve it.

---

## Credits

Built by combining insights from:

- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP LLM Top 10](https://genai.owasp.org/)
- [CWE/MITRE](https://cwe.mitre.org/)
- The Agentic Dev's 4-layer pipeline concept
- Real-world pentest experience

Made for the Claude Code community.
