# Branch protection recommendations

These are the recommended GitHub settings for the `main` branch of `secops-telemetry-lab`. Apply them under **Settings > Rules > Rulesets > New branch ruleset** (or classic branch protection).

## Branch ruleset for `main`

| Setting | Recommended | Why |
|---------|-------------|-----|
| Require a pull request before merging | On, 1 approval (0 for a solo repo, see note) | Nothing reaches `main` without review |
| Dismiss stale approvals when new commits are pushed | On | An approval only covers what was reviewed |
| Require status checks to pass | On (add the CI secret-scan and test jobs once CI exists) | A leaked secret or failing test blocks the merge |
| Require branches to be up to date before merging | On | Checks run against the real merge result |
| Require conversation resolution | On | Review comments are not dropped |
| Require signed commits | On, if commit signing is set up | Authorship can be verified |
| Require linear history | On | Clean, easy-to-bisect history |
| Block force pushes | On | History cannot be rewritten silently |
| Restrict deletions | On | `main` cannot be deleted |
| Include administrators | On | The rules also apply to the repo owner |

**Solo-repo note:** with a single maintainer, requiring 1 approval blocks you from merging your own pull requests. Set approvals to 0, or add yourself as a bypass actor, and keep the other rules.

## Repository settings

Under **Settings > Code security**:

- **Secret scanning:** enable.
- **Push protection:** enable. GitHub then rejects known token formats server-side, as a second layer behind gitleaks.
- **Private vulnerability reporting:** enable. This is the reporting path that `SECURITY.md` points to.
- **Dependabot alerts and security updates:** enable.

Under **Settings > Actions > General**, set workflow permissions to **read-only** by default.

## Local setup (every clone)

The pre-commit hook is not copied by `git clone`, so each contributor installs it once:

```bash
pip install pre-commit        # or: python -m pip install pre-commit
pre-commit install            # or: python -m pre_commit install
```

The hook runs `gitleaks` on every commit using `.gitleaks.toml`. gitleaks must be installed and on the PATH.

Hooks are advisory, because anyone can skip them with `git commit --no-verify`. CI and the branch ruleset above are the enforced layer.

## If a secret is committed anyway

1. **Revoke or rotate it first.** Treat it as compromised from the moment it was pushed.
2. Remove it from history with `git filter-repo` or BFG, then force-push. This needs the ruleset to be lifted temporarily.
3. Ask collaborators to re-clone the repository.
4. Report it privately as described in [SECURITY.md](SECURITY.md).
