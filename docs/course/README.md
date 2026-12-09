# Athena Practitioner Course

> **Working title:** Automated Web Pentesting with Athena - From Scope to Proof
>
> **Status:** Draft syllabus (course baseline not yet frozen)
>
> **Tool baseline:** Athena v1.0.0 (`python athena.py --version`)

---

## 1. Who this course is for

| Audience | Assumed knowledge |
|---|---|
| Junior pentesters / security analysts | HTTP basics, browser dev tools, command line |
| Developers doing authorized security testing | Reading JSON/HTML, basic Python environment setup |
| Red-team / blue-team operators adding automation | Scope, rules of engagement, reporting |

**Not for:** complete beginners with no networking or Linux/Windows CLI experience.

**Outcomes.** By the end, a student can:

1. Install, configure, and verify Athena on a clean machine.
2. Scope an engagement and operate inside Athena's authorization/scope gates.
3. Run discovery, vulnerability, authenticated, and full assessments.
4. Read evidence correctly: `confirmed` vs `unverified` vs `inconclusive`.
5. Use external engines (nuclei, sqlmap, dalfox, wafw00f, httpx) without over-trusting them.
6. Use AI triage as an assistant, never as proof.
7. Produce HTML/JSON/CSV/SARIF deliverables and a client readout.
8. State the tool's limitations honestly.

**Ethics and legality.** Every lab uses a local, deliberately vulnerable target
(OWASP Juice Shop, DVWA, or WebGoat) on an isolated VM/network. No lesson may
be recorded against a host the instructor does not own or have written
authorization to test.

---

## 2. Course structure

Eleven modules. Modules 0-8 are core; 9 is optional/advanced; 10 is the capstone.

| # | Module | Main modes / flags | Deliverable |
|---|---|---|---|
| 0 | Orientation, ethics, and lab setup | - | Signed lab scope + clean lab snapshot |
| 1 | Install, configure, verify | `--version`, `--help`, `--list-tools` | Clean-install log |
| 2 | First recon | `-m discovery` | Asset inventory |
| 3 | Reading discovery output and reports | `-o html,json,csv,sarif` | Annotated report |
| 4 | Vulnerability scanning and external engines | `-m vuln`, `--no-nuclei`, `--no-sqlmap`, ... | Finding triage sheet |
| 5 | Proof and verification | `--no-verify`, `--oob-domain`, `--oob-wait` | Proof table |
| 6 | Authenticated coverage | `--auth-user`, `--auth-pass`, `--auth-totp`, `--auth-flow`, `--validate-auth` | Auth scan diff |
| 7 | CVE/KEV enrichment and AI triage | `--no-kev`, `NVD_API_KEY`, AI provider config | Prioritized risk register |
| 8 | Full assessment and integrations | `-m all`, `--api`, `--resume`, VS Code agent | Full report + SARIF |
| 9 | Post-exploitation (lab only, optional) | `--post*` | Lab chain log |
| 10 | Capstone assessment | student's choice | Report + 10-minute readout |

### Module template

Every module is produced from the same template so the course stays consistent:

1. **Goal** - one sentence.
2. **Concept** - the minimum theory needed for the commands.
3. **Walkthrough** - exact commands with expected output.
4. **What can go wrong** - WAF, timeouts, missing tools, bad credentials, scope denial.
5. **Lab** - isolated target + student task.
6. **Deliverable** - what the student produces.
7. **Knowledge check** - 3-5 questions.
8. **Instructor recording checklist** - the five gates in section 4.

---

## 3. Module details

### Module 0 - Orientation, ethics, and lab setup

- What automated pentesting is and is not.
- Authorization, scope, rules of engagement, safe mode, and the audit trail.
- Stand up a local lab (Juice Shop / DVWA / WebGoat) and verify isolation.
- **Lab:** write a one-page scope for the local target and get it signed/approved.
- **Deliverable:** lab scope + clean VM snapshot.

### Module 1 - Install, configure, verify

- Python 3.10+, virtual environment, requirements, optional extras.
- `.env` configuration: profile, safe mode, AI provider (optional), `NVD_API_KEY` (optional).
- Install external tools with `python scripts/install_tools.py`; verify with `--list-tools`.
- Profiles: `stealth`, `balanced`, `aggressive`, `debug`.
- **Lab:** clean install from scratch; record `--version`, `--help`, `--list-tools`.
- **Deliverable:** install log + screenshot of detected tools.
- **Teaching point:** missing tools must degrade cleanly, never crash.

### Module 2 - First recon

- Discovery phases: crawl, subdomains, ports, fingerprinting, DNS/TLS, hidden assets.
- `-m discovery` on the lab target; compare `-p balanced` vs `-p stealth`.
- Read the recon pack (TLS, vhost, origin, JS secrets, supply chain).
- **Lab:** inventory every host, port, technology, and admin panel found.
- **Deliverable:** asset inventory table.
- **Teaching point:** discovery is evidence collection, not exploitation.

### Module 3 - Reading discovery output and reports

- Report formats: HTML, JSON, CSV, SARIF.
- Severity vs confidence vs state; `unverified` is a lead, not a failure.
- Attack graph and correlation: native + external-tool findings.
- **Lab:** annotate five findings with source, evidence, and next action.
- **Deliverable:** annotated report.
- **Teaching point:** never present a finding you cannot explain.

### Module 4 - Vulnerability scanning and external engines

- Native checks: SQLi, XSS, command injection, LFI, SSRF, SSTI, XXE, CSRF, CORS, JWT, headers, and more.
- WAF gate and rate tuning; why `balanced` beats `aggressive` on a WAF.
- External engines: nuclei, sqlmap, dalfox, wafw00f, httpx; what each may and may not claim.
- **Lab:** run `-m vuln`, then disable one engine at a time and compare.
- **Deliverable:** finding triage sheet with source and engine.
- **Teaching point:** a tool's "no match" is not proof of absence.

### Module 5 - Proof and verification

- Proof tiers: L1 response/observed, L2 differential, L3 timing/OOB.
- `confirmed` vs `possible` vs `inconclusive` vs `unverified`.
- `--no-verify` behavior; why disabling proof is rarely appropriate.
- OOB setup with `--oob-domain` and `--oob-wait`.
- **Lab:** take three findings and classify their proof; attempt one OOB confirmation.
- **Deliverable:** proof table with evidence links.
- **Teaching point:** "no proof" is not "not vulnerable".

### Module 6 - Authenticated coverage

- Single form login, cookie replay, session verification.
- TOTP/MFA (`--auth-totp`, prefer the env var) and declarative browser flows (`--auth-flow`).
- Verify the session before scanning with `--validate-auth`.
- Headless crawl and its page cap; SPA limits.
- **Lab:** scan the lab anonymously, then authenticated; diff the results.
- **Deliverable:** auth scan diff.
- **Teaching point:** an unverified login must fail closed, not silently scan anonymously.

### Module 7 - CVE/KEV enrichment and AI triage

- Fingerprinted technology -> CVE mapping; CVSS and version-range matching.
- CISA KEV badges; `--no-kev`.
- NVD rate limits and `NVD_API_KEY`.
- AI providers and failover; AI is downgrade-only and never proof.
- **Lab:** prioritize ten findings into a risk register with business context.
- **Deliverable:** prioritized risk register.
- **Teaching point:** deterministic evidence outranks any LLM statement.

### Module 8 - Full assessment and integrations

- `-m all` end-to-end; checkpoint/resume (`--resume`, `--restart`).
- REST API (`--api`) and the VS Code agent (scan, cancel, SSE progress, SARIF Problems).
- CI/SARIF export; history store (`--history`, `--export-history`).
- **Lab:** run a full assessment and deliver HTML + JSON + SARIF.
- **Deliverable:** full report package.
- **Teaching point:** reproducibility and auditability are part of the result.

### Module 9 - Post-exploitation (optional, lab only)

- The seven phases: foothold, enumeration, privesc, lateral, data collection, persistence, cleanup.
- Sessions, transports, EDR policy, and scope gating.
- Why this module never runs against a shared or production host.
- **Lab:** isolated lab only; instructor-supervised.
- **Deliverable:** lab chain log with cleanup verification.

### Module 10 - Capstone

- Scope, plan, execute, verify, report, and present.
- Student picks a lab target not used in earlier modules.
- **Deliverable:** full report + 10-minute client readout + lessons learned.
- **Pass criteria:** honest proof classification, no unsupported claims, reproducible commands.

---

## 4. The testing phase (course production gate)

No module is recorded or published until it passes all five gates on a clean machine.

### Gate 0 - Clean install

- Fresh VM or fresh virtual environment.
- No `.env`, no external tools, no cached reports.
- Expected: Athena starts, reports missing tools honestly, and never crashes.

### Gate 1 - Happy path

- Every command in the module runs on the isolated lab target.
- Expected output is captured verbatim (trim secrets, user paths, and API keys).
- Timing is recorded as a range, not a promise.

### Gate 2 - Negative path

- Wrong credentials, missing tool, unreachable host, WAF/timeout, out-of-scope target.
- Expected: honest `skipped` / `inconclusive` / `denied` output, no false `confirmed`.

### Gate 3 - Repeatability

- Run the module twice.
- Deterministic sections must match; AI/network-dependent sections are marked "varies".
- Diff the two JSON reports and explain every difference.

### Gate 4 - Student pilot

- One person who did not write the module follows it without help.
- Every confusion point becomes a doc fix or a script fix.
- Only then is the module recorded.

### Gate 5 - Archive

- Tag the tool version (`course-baseline-<date>`).
- Archive the exact report artifacts used in the lesson.
- Record the OS, Python version, tool versions, and network assumptions.

### Course acceptance checklist

- [ ] Keys rotated; no live secrets in recordings or screenshots.
- [ ] Repo root cleaned; only source, tests, config, docs, and CI in the clone.
- [ ] `source_recon.py` either wired and tested or removed.
- [ ] Offline tests cover TOTP and browser login flow.
- [ ] AI test fixture is hermetic (no live LLM calls during `pytest`).
- [ ] Full suite runs to completion and is recorded.
- [ ] One full `-m full -o all` lab run archived as reference output.
- [ ] VS Code extension packaged, or manual install path documented.
- [ ] Known limitations page approved (proof, auth, post-ex, orchestration seams).

---

## 5. Known limitations students must hear

1. **Proof is read-only.** Confirmed means evidence exists; unverified means no
   proof was obtained, not that the target is safe.
2. **Authentication is bounded.** One form login plus optional TOTP or a scripted
   browser flow. No SSO/SAML/OAuth/WebAuthn/API-token auth.
3. **Headless coverage is capped.** Default 30 pages, same origin; it is not a
   full browser DAST.
4. **Some pipeline stages are interfaces only.** `engagement`, `recon`,
   `validation`, `initial_access`, `post_exploitation_assessment`,
   `attack_path_analysis`, and `impact_assessment` return
   `STAGE_NOT_IMPLEMENTED`.
5. **External tools are optional.** Missing binaries degrade cleanly; WAF
   tarpits and free-tier AI limits change results.
6. **Post-exploitation is lab-only.** It is high-risk, gated, and requires
   explicit authorization.
7. **Noise is real.** Full scans can trip WAF/IPS and block the source IP.

---

## 6. Lab stack

| Component | Recommendation |
|---|---|
| Targets | OWASP Juice Shop, DVWA, WebGoat |
| Isolation | Local VM or Docker network with no route to production |
| Client | Browser + `curl`; optional VS Code with the Athena extension |
| Evidence | Screenshots, JSON/HTML/SARIF reports, command transcript |
| Reset | Snapshot before every module |

---

## 7. Production order

1. Freeze a course baseline (commit + tag).
2. Finish the acceptance checklist in section 4.
3. Record Module 0 and Module 1 as the pilot.
4. Run Gate 4 on the pilot; fix all confusion points.
5. Record Modules 2-8 in order.
6. Produce Module 9 only after a supervised lab rehearsal.
7. Build the capstone rubric and pilot it with one student.
