<p align="center"><img src="assets/caphound.png" width="400" alt="CAPHound logo"></p>

# CAPHound

CAPHound reads Entra ID Conditional Access (CA) policies from a roadrecon database and writes them as a BloodHound OpenGraph JSON file. Each policy include and exclude becomes an edge in the graph. BloodHound can then find paths to a CA bypass, for example control of a group that an MFA policy excludes.

CAPHound adds these node and edge kinds:

| Kind | Type | Meaning |
|------|------|---------|
| `CAPolicy` | Node | A CA policy. |
| `CANamedLocation` | Node | A named location. |
| `CAIncludedIn`, `CAExcludedFrom` | Edge | A user, group, role or service principal is in or out of a policy. |
| `CAAppIncludedIn`, `CAAppExcludedFrom` | Edge | A target app is in or out of a policy. |
| `CALocationIncludedIn`, `CALocationExcludedFrom` | Edge | A named location is in or out of a policy. |
| `CAEgressesFrom` | Edge | A computer you control connects from a named location. |
| `CACanModify` | Edge | A role or service principal can create, change or delete CA policies. |

## Requirements

- Python 3.10 or later.
- [uv](https://docs.astral.sh/uv/) is optional but makes setup easier. Any Python virtual environment works.
- BloodHound CE with AzureHound data for the same tenant. CAPHound edges connect to the AzureHound nodes.

## Install

```bash
git clone https://github.com/chryzsh/CAPHound
cd CAPHound
uv venv
uv pip install -e .
source .venv/bin/activate
```

This installs `caphound` and `roadrecon` into `.venv`. CAPHound uses the [chryzsh/CAPSlock](https://github.com/chryzsh/CAPSlock) fork to parse the policies, pinned in `pyproject.toml` to a commit on the `dev` branch. Install from a clone: `caphound queries` reads the `queries/` folder of the repo.

## Getting started

1. Collect the tenant with roadrecon. Any member user can do this. roadrecon reads CA policies through the Azure AD Graph API, which does not need an admin role.

   ```bash
   roadrecon auth -u alice@contoso.com
   roadrecon gather
   ```

   `roadrecon auth` asks for the password. For other sign-in methods, such as `--device-code`, run `roadrecon auth --help`. `roadrecon gather` writes `roadrecon.db` in the current folder. It collects the CA policies itself, so you do not need `roadrecon plugin policies`.

2. Export the policies:

   ```bash
   caphound export --db roadrecon.db -o caphound.json
   ```

   Optional: to map computers you control to the named locations they connect from, give a CSV with the header `computer,ip`. A computer is a SID or a FQDN.

   ```csv
   computer,ip
   WS01.CONTOSO.LOCAL,203.0.113.10
   ```

   ```bash
   caphound export --db roadrecon.db --egress egress.csv -o caphound.json
   ```

3. Upload `caphound.json` in BloodHound CE under **Quick Upload**, together with your AzureHound data.

4. Set the node icons. Until you do, BloodHound CE shows a question mark for the new node kinds. Create an API token under **My Profile** > **API Key Management**, then run:

   ```bash
   caphound icons --url http://127.0.0.1:8080 --token-id <id> --token-key <key>
   ```

   You can also use `--jwt <token>`, or set `BH_TOKEN_ID` and `BH_TOKEN_KEY`. Use `--color` to change the icon colour.

5. Import the saved queries:

   ```bash
   caphound queries -o caphound-queries.zip
   ```

   In BloodHound CE, open **Explore** > **Cypher** > **Saved Queries** > **Import** and select `caphound-queries.zip`.

## Queries

The [queries](queries/) folder holds Cypher queries that find CA bypass paths, such as principals excluded from MFA policies, who can change those exclusions, and who can write CA policies. The first `//` lines of each file describe what it finds.

BloodHound CE fails a query that names an edge kind it has never seen, with the error "unable to map kinds". A tenant can lack a CA edge kind, for example `CALocationExcludedFrom` when no policy excludes a named location. The queries therefore filter CA edge kinds with `type(r) IN [...]`, which returns no rows instead of an error. Queries 08 and 16 are shortest-path queries and still name `CAExcludedFrom` and `CACanModify` directly.

## Credits

- [CAPSlock](https://github.com/rbnroot/CAPSlock) by Lee Robinson ([rbnroot](https://github.com/rbnroot)), and the SpecterOps post [Stop the CAP: Making Entra ID Conditional Access Make Sense Offline](https://specterops.io/blog/2026/02/17/stop-the-cap-making-entra-id-conditional-access-make-sense-offline/).
- [ROADtools](https://github.com/dirkjanm/ROADtools) by Dirk-jan Mollema.

## Licence

GPL-3.0-or-later, the same as CAPSlock. See [LICENSE](LICENSE).
