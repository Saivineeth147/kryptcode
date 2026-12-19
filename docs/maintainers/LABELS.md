# Labels

| Label | Meaning |
|---|---|
| `bug` | Something does not work as documented |
| `enhancement` | New capability or change |
| `needs-triage` | New, not yet looked at (set by issue forms) |
| `good first issue` | Small, well described, good for a new contributor |
| `help wanted` | Maintainers would welcome a PR |
| `security` | Security hardening (vulnerabilities go through private reporting, not issues) |
| `security-sensitive` | PR touches the request pipeline, secrets, OAuth or the CA; needs a code-owner review |
| `area/proxy`, `area/secrets`, `area/oauth`, `area/policy`, `area/config`, `area/cli`, `area/ci` | Where the change is (set by the labeler) |
| `docs` | Documentation |
| `dependencies` | Dependabot updates |
| `stale` | No activity; closes soon |
| `pinned` | Never goes stale |
| `breaking` | Changes config or CLI behavior; must be in the changelog |

`scripts/labels.sh` creates them with the GitHub CLI.
