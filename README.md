<p align="center"><img src="assets/caphound.png" width="400" alt="CAPHound logo"></p>

# CAPHound

CAPHound reads Entra ID Conditional Access (CA) policies from a roadrecon database and writes them to a BloodHound OpenGraph JSON file. Each policy include and exclude becomes an edge in the graph. BloodHound then finds paths to a CA bypass, such as control of a group that an MFA policy excludes.

CAPHound adds these node and edge kinds:

| Kind | Type | Meaning |
|------|------|---------|
| `CAPolicy` | Node | A CA policy. |
| `CANamedLocation` | Node | A named location. |
| `CAMFAScope` | Node | An app scope that CAPHound checks for MFA coverage (Any app, Azure management). |
| `CAIncludedIn`, `CAExcludedFrom` | Edge | A policy includes or excludes a user, group, role or service principal. |
| `CAAppIncludedIn`, `CAAppExcludedFrom` | Edge | A policy includes or excludes a target app. |
| `CALocationIncludedIn`, `CALocationExcludedFrom` | Edge | A policy includes or excludes a named location. |
| `CAEgressesFrom` | Edge | A computer you control connects from a named location. |
| `CACanModify` | Edge | A role or service principal can create, change or delete CA policies. |
| `CANoMFA` | Edge | A user reaches an app scope without an enforced MFA policy that an attacker cannot avoid. |

## Requirements

- Python 3.10 or later, and [uv](https://docs.astral.sh/uv/).
- BloodHound CE with AzureHound data for the same tenant.

## Install

```bash
git clone https://github.com/chryzsh/CAPHound
cd CAPHound
uv venv
uv pip install -e .
source .venv/bin/activate
```

This installs `caphound` and `roadrecon`. Install from a clone, because `caphound queries` reads the repo's `queries/` folder.

See [docs/usage.md](docs/usage.md) for usage, MFA coverage and the queries.

## Credits

- [CAPSlock](https://github.com/rbnroot/CAPSlock) by Lee Robinson ([rbnroot](https://github.com/rbnroot)), and the SpecterOps post [Stop the CAP: Making Entra ID Conditional Access Make Sense Offline](https://specterops.io/blog/2026/02/17/stop-the-cap-making-entra-id-conditional-access-make-sense-offline/).
- [ROADtools](https://github.com/dirkjanm/ROADtools) by Dirk-jan Mollema.

## Licence

GPL-3.0-or-later, the same as CAPSlock. See [LICENSE](LICENSE).
