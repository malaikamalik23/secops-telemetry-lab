# secops-telemetry-lab

An isolated security lab: secret-scanning guardrails, a vulnerability disclosure policy, and a **deterministic synthetic SIEM log generator** that produces realistic authentication and API telemetry, including attacks, for detection-engineering practice.

Everything is synthetic. Source IPs come from RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), emails use `example.test`, and no real credentials or tokens are ever emitted.

## Contents

|Path|Purpose|
|-|-|
|`.gitignore`|Blocks `.env\*`, `\*.pem`, `\*.key`, keystores, credential files and generated logs|
|`.gitleaks.toml`|Extends gitleaks defaults with rules for private keys, bearer tokens and dotenv-style secrets|
|`.pre-commit-config.yaml`|Runs gitleaks on every commit and blocks the commit if a secret is staged|
|`SECURITY.md`|Scope, response SLA and coordinated disclosure path|
|`docs/BRANCH\_PROTECTION.md`|Recommended GitHub branch ruleset and repo settings|
|`docs/THREAT_MODEL.md`|STRIDE threat model for authentication, resume uploads, tenant isolation and certificate signing|
|`src/siem\_loggen/`|The log generator (Python standard library only, 3.9+)|
|`tests/`|Unit tests for the generator|

## Quick start

```bash
git clone https://github.com/malaikamalik23/secops-telemetry-lab
cd secops-telemetry-lab

# 1. Install the pre-commit secret gate (needs gitleaks on your PATH)
python -m pip install pre-commit
python -m pre\_commit install

# 2. Run the tests
python -m unittest discover -s tests -v

# 3. Generate logs
PYTHONPATH=src python -m siem\_loggen --seed 1337 --out out --labels
```

On PowerShell, set the path with `$env:PYTHONPATH = "src"` before step 3.

Options: `--seed N`, `--start 2026-01-05T00:00:00Z`, `--hours 24`, `--users 60`, `--no-attacks`, `--labels`.

## What the generator produces

Files written to `out/`: `auth.jsonl`, `api.jsonl`, and with `--labels` also `labels.jsonl` (ground truth, kept separate so detections can be scored without peeking).

|Scenario|What it looks like|
|-|-|
|Baseline|Per-user home IP and user agent, a working-hours traffic curve, logins with the occasional typo, MFA state, reads of the user's own objects, a few 404s and 500s, logouts|
|Brute force|One IP against one account, 60 to 120 failures about a second apart, then a successful login (compromise)|
|Password spray|3 IPs, about 40 accounts tried once each, plus non-existent admin accounts, low and slow|
|IDOR probe|A logged-in user walks sequential `/api/v1/orders/{id}` values owned by other users at machine speed: mostly `403 deny\_not\_owner`, a few `200` where ownership checks are missing|

Sample auth event:

```json
{"ts":"2026-01-05T00:08:33.095Z","event\_id":"evt-00000539-0000000","event":"login","outcome":"failure","reason":"bad\_password","user":"kiran@example.test","user\_id":"u1010","src\_ip":"198.51.100.56","ua":"okhttp/4.12.0","geo":"Karachi"}
```

Quick detection checks with `jq` (optional):

```bash
# IPs with many failed logins
jq -r 'select(.outcome=="failure") | .src\_ip' out/auth.jsonl | sort | uniq -c | sort -rn | head -3
# Users probing other users' objects
jq -r 'select(.authz=="deny\_not\_owner") | .user\_id' out/api.jsonl | sort | uniq -c | sort -rn | head -3
```

### Determinism

One `random.Random(seed)` drives every choice, and timestamps come from `--start`, never the wall clock. The same arguments produce byte-identical files:

```bash
PYTHONPATH=src python -m siem\_loggen --seed 1337 --out /tmp/a
PYTHONPATH=src python -m siem\_loggen --seed 1337 --out /tmp/b
diff -r /tmp/a /tmp/b \&\& echo identical
```

## Secret scanning

Install [gitleaks](https://github.com/gitleaks/gitleaks), then:

```bash
gitleaks detect --no-git --source . --config .gitleaks.toml --redact   # scan the working folder
gitleaks detect --config .gitleaks.toml --redact                       # scan git history
```

### Demo: the gate blocks a leak

```bash
echo "API\_TOKEN=abcd1234""abcd1234""abcd1234" > leak\_env.txt
git add leak\_env.txt
git commit -m "should be blocked"     # gitleaks hook fails, commit is cancelled
git rm --cached leak\_env.txt \&\& rm leak\_env.txt
```

Hooks can be skipped with `--no-verify`, so branch protection and CI are the enforced layer. See [docs/BRANCH\_PROTECTION.md](docs/BRANCH_PROTECTION.md).

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

See [LICENSE](LICENSE).

