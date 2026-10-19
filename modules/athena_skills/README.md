# Athena Skills

Athena skills are specialized knowledge packages that guide Athena agents with deep expertise in specific vulnerability types, technologies, and testing methodologies. Each skill provides advanced techniques, practical examples, and validation methods that go beyond baseline security knowledge.

## Structure

Each skill is a markdown file under `modules/athena_skills/vulnerabilities/<family>.md` that provides:

- Applicability criteria for the vulnerability family
- Payload recommendations
- FACT vs HYPOTHESIS distinction guidance
- Severity assessment guidance

## Skill List

| File | Vulnerability Family |
|------|---------------------|
| `sql_injection.md` | SQL Injection |
| `xss.md` | Cross-Site Scripting |
| `ssrf.md` | Server-Side Request Forgery |
| `rce.md` | Remote Code Execution |
| `xxe.md` | XML External Entity |
| `ssti.md` | Server-Side Template Injection |
| ... | ... |

Skills are loaded automatically by Athena agent scanning when enabled via `--agents`.
