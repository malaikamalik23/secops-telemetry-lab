\# Security Policy



`secops-telemetry-lab` is an educational security lab. It generates \*\*synthetic\*\* authentication and API telemetry and enforces secret scanning on its own repository. It holds no real user data, credentials or production systems.



\## Supported versions



| Version | Supported |

|---------|-----------|

| `main` (latest) | Yes |

| Anything else | No |



\## Scope



\*\*In scope\*\*



\- Code in this repository: the log generator, scripts, git hooks and CI workflows.

\- Secret-scanning bypasses: a way to commit a `.env` file, PEM private key or bearer token past `.gitleaks.toml`, the pre-commit hook or CI.

\- Bugs in the generator that write outside the chosen output folder, execute input, or emit real-looking credentials or non-reserved IP addresses.

\- Real secrets or personal data accidentally committed to this repository or its history.



\*\*Out of scope\*\*



\- Third-party tools (gitleaks, pre-commit, GitHub, Python). Please report those to their maintainers.

\- Attacks on any system other than this repository. The "attacks" in the generated logs (brute force, password spray, IDOR probes) are fictional events using documentation-only IP ranges; there is no live target.

\- Social engineering, physical attacks, and denial-of-service against GitHub.

\- Automated scanner output with no demonstrated impact.



Do not test against infrastructure you do not own.



\## Reporting a vulnerability



Please use \*\*GitHub Private Vulnerability Reporting\*\*: open the repository's \*\*Security\*\* tab and choose \*\*Report a vulnerability\*\*.



\*\*Do not open a public issue or pull request for a vulnerability.\*\*



A good report includes:



\- the affected file or commit,

\- steps to reproduce,

\- the impact,

\- a suggested fix, if you have one.



Never include real secrets in a report. Redact them first.



\## Response SLA



| Stage | Target |

|-------|--------|

| Acknowledge your report | within 3 business days |

| Initial triage and severity | within 7 days |

| Fix or mitigation, critical or high severity | within 14 days |

| Fix or mitigation, medium or low severity | within 30 days |

| Status updates while the report is open | at least every 7 days |



These are best-effort targets for a student-maintained project.



\## Coordinated disclosure



1\. You report the issue privately, as described above.

2\. We confirm it, reproduce it and agree a severity with you.

3\. We develop and release a fix, and credit you unless you prefer to stay anonymous.

4\. The issue is disclosed publicly after the fix ships, or \*\*90 days\*\* after your report, whichever comes first. We can agree a different date if the issue is complex.



\## If you find a leaked secret in this repository



1\. Treat it as compromised and \*\*rotate or revoke it immediately\*\*. Deleting the commit is not enough.

2\. Report it privately as described above so history can be cleaned if needed.

3\. Never paste the secret value in an issue, pull request or comment.



\## Safe harbour



We will not take action against researchers who act in good faith within this policy, avoid privacy violations and service disruption, and give us reasonable time to fix issues before disclosure.



\## Preventive controls in this repository



\- `.gitignore` blocks `.env\*`, `\*.pem`, `\*.key`, keystores and credential files.

\- `.gitleaks.toml` adds rules for private keys, bearer tokens and dotenv-style secrets.

\- A pre-commit hook runs gitleaks on every commit, and CI repeats the scan on every push and pull request.

\- Recommended GitHub branch protection settings are in \[docs/BRANCH\_PROTECTION.md](docs/BRANCH\_PROTECTION.md).

