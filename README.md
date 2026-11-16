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

## Getting started

1. Collect the tenant with roadrecon.

   ```bash
   roadrecon auth -u alice@contoso.com
   roadrecon gather
   ```

2. Export the policies to OpenGraph JSON.

   ```bash
   caphound export --db roadrecon.db -o caphound.json
   ```

3. In BloodHound CE, upload `caphound.json` with your AzureHound data under **Quick Upload**.

4. Set the node icons with an API token from **My Profile** > **API Key Management**.

   ```bash
   caphound icons --url http://127.0.0.1:8080 --token-id <id> --token-key <key>
   ```

5. Build the saved queries, then import the zip under **Explore** > **Cypher** > **Saved Queries** > **Import**.

   ```bash
   caphound queries -o caphound-queries.zip
   ```

## Options

- `caphound export --egress egress.csv` adds `CAEgressesFrom` edges from computers you control to the named locations they connect from. The CSV has the header `computer,ip`, and each computer is a SID or an FQDN, for example `WS01.CONTOSO.LOCAL,203.0.113.10`.
- `caphound export --owned-location "Office HQ"` marks a named location you control, by name or ID. Repeat it for several locations. The MFA coverage check then treats a policy that excludes that location as avoidable.
- `caphound icons --jwt <token>` uses a JWT instead of an API token. You can also set `BH_TOKEN_ID` and `BH_TOKEN_KEY`.
- `caphound icons --color` changes the icon colour.
- `caphound clear --url <url> --token-id <id> --token-key <key>` deletes the CAPHound edges from BloodHound before you upload a newer export. It deletes no nodes.

See [docs/usage.md](docs/usage.md) for how MFA coverage works, how to update CAPHound data in BloodHound, and notes on the queries.

## Credits

- [CAPSlock](https://github.com/rbnroot/CAPSlock) by Lee Robinson ([rbnroot](https://github.com/rbnroot)), and the SpecterOps post [Stop the CAP: Making Entra ID Conditional Access Make Sense Offline](https://specterops.io/blog/2026/02/17/stop-the-cap-making-entra-id-conditional-access-make-sense-offline/).
- [ROADtools](https://github.com/dirkjanm/ROADtools) by Dirk-jan Mollema.

## Licence

GPL-3.0-or-later, the same as CAPSlock. See [LICENSE](LICENSE).
