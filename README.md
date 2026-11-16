<p align="center"><img src="assets/caphound.png" width="400" alt="CAPHound logo"></p>

# CAPHound

CAPHound reads Entra ID Conditional Access (CA) policies from a roadrecon database and writes them as a BloodHound OpenGraph JSON file. Each policy include and exclude becomes an edge in the graph. BloodHound can then find paths to a CA bypass, for example control of a group that an MFA policy excludes.

CAPHound adds these node and edge kinds:

| Kind | Type | Meaning |
|------|------|---------|
| `CAPolicy` | Node | A CA policy. |
| `CANamedLocation` | Node | A named location. |
| `CAMFAScope` | Node | An app scope CAPHound checks MFA coverage for (Any app, Azure management). |
| `CAIncludedIn`, `CAExcludedFrom` | Edge | A user, group, role or service principal is in or out of a policy. |
| `CAAppIncludedIn`, `CAAppExcludedFrom` | Edge | A target app is in or out of a policy. |
| `CALocationIncludedIn`, `CALocationExcludedFrom` | Edge | A named location is in or out of a policy. |
| `CAEgressesFrom` | Edge | A computer you control connects from a named location. |
| `CACanModify` | Edge | A role or service principal can create, change or delete CA policies. |
| `CANoMFA` | Edge | A user reaches an app scope with no enforced MFA policy an attacker cannot avoid. |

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

This installs `caphound` and `roadrecon` into `.venv`. CAPHound reads the policies and named locations straight from the roadrecon database, with parsing based on CAPSlock's. Install from a clone: `caphound queries` reads the `queries/` folder of the repo.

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

   Optional: if you control a named location, for example a trusted office range or a VPN exit, name it with `--owned-location` (by name or ID, repeat for several). A policy that includes all locations but excludes an owned location is then treated as avoidable in the MFA coverage check below.

   ```bash
   caphound export --db roadrecon.db --owned-location "Office HQ" -o caphound.json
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

## MFA coverage

A single exclusion is one edge in the graph, but "is this user covered by no enforced MFA policy at all?" is a question across every policy at once. BloodHound cannot answer it, so CAPHound computes it at export time and writes it as `CANoMFA` edges from each uncovered user to a `CAMFAScope` node.

CAPHound reports two scopes, defined in `caphound/coverage.py`:

- **Any app**: the user can reach at least one app without MFA. The name is "Any app" because one excluded app is enough; it does not mean every app is open. The `CANoMFA` edge reason names the excluded app when a blanket policy covers every app but one.

On the Any app scope the `CANoMFA` edge carries a `gap` property that separates two cases, because a blanket policy that excludes one app can otherwise cover a large part of the tenant and drown the signal:

- `gap = "all_apps"`: no enforced MFA policy covers a normal sign-in to every app for the user, so there is no second factor on any app. This is the hard case.
- `gap = "excluded_apps"`: an enforced MFA policy would cover the user for every app if its app exclusions were ignored, so the only way in without MFA is an app the policy excludes. The `excluded_apps` property lists those apps (names, or IDs when roadrecon has no name). With one baseline MFA policy, the common case, these are exactly the apps reachable without MFA.

Filter on `gap = "all_apps"` to keep only the hard cases. The edge is still written in both cases, so no gap is hidden.
- **Azure management** (app `797f4846-ba00-4fd7-ba43-dac1f8f63013`): the user can reach the portal, ARM and `az` without MFA.

A policy covers a user for a scope only when all of these hold:

- It is enforced and requires MFA: state on and `requires_mfa`, the same test the other MFA queries use. Report-only and off policies never cover.
- Its app targeting covers the scope. For **Any app**, the policy must target all apps and exclude none, because one excluded app is a way in without MFA. For a named scope, the policy must target that app (or all apps) and not exclude it.
- It includes the user: all users, directly, through a group (including nested groups), or through a directory role (including roles held through a role-assignable group).
- It does not exclude the user by any of those means.
- Its conditions are not ones an attacker can avoid.

Conditions are read from the attacker's point of view:

- **Device platform**: a platform is asserted by the client, so it is spoofable. Include All with no exclusion covers every platform and is not avoidable. Include All with an exclusion, or a specific platform list, is avoidable (the attacker claims a platform the policy does not cover).
- **Client app types**: an unset condition (the common case) or one set to all client apps catches every sign-in and is not avoidable. A specific subset is avoidable.
- **Locations**: a policy scoped to specific locations is avoided by signing in from elsewhere. A policy on all locations that excludes some is avoided only when the attacker owns an excluded location. Mark owned locations with `--owned-location`. An `AllTrusted` exclusion is avoidable when any owned location is trusted.
- **Device filter**: the filter mode is kept. An include-mode filter applies only to matching devices, so the attacker uses a non-matching device. An exclude-mode filter applies to every device except matching ones; it is reported as avoidable too, because the attacker can often present a matching device, and the reason says so.
- **User actions, auth contexts, sign-in risk, user risk**: these already set `requires_mfa` false in the policy parser, so such a policy does not count as covering a normal sign-in.

These condition choices are conservative: they can mark a policy that really covers as avoidable, which over-reports a gap rather than hiding one.

Guests are handled from what the policy parser records. A member user is neither included nor excluded by a `GuestsOrExternalUsers` clause. A guest (any `userType` other than Member) is included by a guests include and excluded by a guests exclude. The fine-grained guest-type bitmask is not modelled.

Disabled accounts (`accountEnabled` false in roadrecon) get no `CANoMFA` edge: they are not a sign-in an attacker can use. A user with no `accountEnabled` value counts as enabled.

## Queries

The [queries](queries/) folder holds Cypher queries that find CA bypass paths, such as principals excluded from MFA policies, who can change those exclusions, and who can write CA policies. The first `//` lines of each file describe what it finds. The saved query keeps that comment header, so the docs show when you open the query in the Cypher editor.

Queries 18 and 19 find tier zero users who reach an app scope without MFA, and paths to them from owned cloud principals. Query 21 is the hybrid version: it starts from an owned on-premises AD account and crosses `SyncedToEntraUser` into Entra, because red teams usually own AD accounts rather than cloud accounts. Query 21 needs SharpHound (AD) data in the graph; in an Entra-only graph the AD edge kinds it names are absent and BloodHound answers "unable to map kinds".

BloodHound CE fails a query that names an edge kind it has never seen, with the error "unable to map kinds". A tenant can lack a CA edge kind, for example `CALocationExcludedFrom` when no policy excludes a named location. The queries therefore filter CA edge kinds with `type(r) IN [...]`, which returns no rows instead of an error. Queries 08 and 16 are shortest-path queries and still name `CAExcludedFrom` and `CACanModify` directly, and query 20 names `CALocationExcludedFrom` directly in a pattern predicate.

## Credits

- [CAPSlock](https://github.com/rbnroot/CAPSlock) by Lee Robinson ([rbnroot](https://github.com/rbnroot)), and the SpecterOps post [Stop the CAP: Making Entra ID Conditional Access Make Sense Offline](https://specterops.io/blog/2026/02/17/stop-the-cap-making-entra-id-conditional-access-make-sense-offline/).
- [ROADtools](https://github.com/dirkjanm/ROADtools) by Dirk-jan Mollema.

## Licence

GPL-3.0-or-later, the same as CAPSlock. See [LICENSE](LICENSE).
