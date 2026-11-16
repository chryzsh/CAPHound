<p align="center"><img src="assets/caphound.png" width="400" alt="CAPHound logo"></p>

# CAPHound

CAPHound reads Entra ID Conditional Access (CA) policies from a roadrecon database and writes them to a BloodHound OpenGraph JSON file. Each policy include and exclude becomes an edge in the graph. BloodHound then finds paths to a CA bypass, for example control of a group that an MFA policy excludes.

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

- Python 3.10 or later.
- Optional: [uv](https://docs.astral.sh/uv/) for setup. Any Python virtual environment works.
- BloodHound CE with AzureHound data for the same tenant. CAPHound edges connect to the AzureHound nodes.
- For queries 10 and 21: SharpHound (AD) data for the on-premises domain.

## Install

```bash
git clone https://github.com/chryzsh/CAPHound
cd CAPHound
uv venv
uv pip install -e .
source .venv/bin/activate
```

This installs `caphound` and `roadrecon` into `.venv`. CAPHound reads policies and named locations straight from the roadrecon database, with a policy parser based on CAPSlock's.

Install from a clone, because `caphound queries` reads the repo's `queries/` folder.

## Getting started

1. Collect the tenant with roadrecon. Any member user can do this: roadrecon reads CA policies through the Azure AD Graph API, which needs no admin role.

   ```bash
   roadrecon auth -u alice@contoso.com
   roadrecon gather
   ```

   `roadrecon auth` prompts for the password. For other sign-in methods, such as `--device-code`, run `roadrecon auth --help`. `roadrecon gather` writes `roadrecon.db` to the current folder and collects the CA policies itself, so you do not need `roadrecon plugin policies`.

2. Export the policies:

   ```bash
   caphound export --db roadrecon.db -o caphound.json
   ```

   Optional: to map computers you control to the named locations they connect from, pass a CSV with the header `computer,ip`. Give each computer as a SID or an FQDN.

   ```csv
   computer,ip
   WS01.CONTOSO.LOCAL,203.0.113.10
   ```

   ```bash
   caphound export --db roadrecon.db --egress egress.csv -o caphound.json
   ```

   Optional: if you control a named location, such as a trusted office range or a VPN exit, name it with `--owned-location`. It takes a name or an ID; repeat it for several locations. The MFA coverage check then treats a policy that includes all locations but excludes an owned one as avoidable.

   ```bash
   caphound export --db roadrecon.db --owned-location "Office HQ" -o caphound.json
   ```

3. In BloodHound CE, upload `caphound.json` together with your AzureHound data under **Quick Upload**.

4. Set the node icons. Until you do, BloodHound CE shows a question mark for the new node kinds. Create an API token under **My Profile** > **API Key Management**, then run:

   ```bash
   caphound icons --url http://127.0.0.1:8080 --token-id <id> --token-key <key>
   ```

   Instead of a token, you can pass `--jwt <token>` or set `BH_TOKEN_ID` and `BH_TOKEN_KEY`. `--color` changes the icon colour.

5. Import the saved queries:

   ```bash
   caphound queries -o caphound-queries.zip
   ```

   In BloodHound CE, open **Explore** > **Cypher** > **Saved Queries** > **Import** and select `caphound-queries.zip`.

## MFA coverage

One exclusion is one edge, and BloodHound finds it. "Does any enforced MFA policy cover this user?" needs every policy at once, and BloodHound cannot answer it. CAPHound computes the answer at export time and writes a `CANoMFA` edge from each uncovered user to a `CAMFAScope` node.

### Scopes

CAPHound reports two scopes, defined in `caphound/coverage.py`:

- **Any app**: the user reaches at least one app without MFA. One excluded app is enough; the name does not mean every app is open. When a blanket policy covers every app but one, the `CANoMFA` edge `reason` names that excluded app.
- **Azure management** (app `797f4846-ba00-4fd7-ba43-dac1f8f63013`): the user reaches the portal, ARM and `az` without MFA.

### The gap property on Any app edges

A blanket policy that excludes one app can leave a large part of the tenant uncovered for Any app and bury the users with no MFA at all. To separate the two cases, each Any app `CANoMFA` edge carries a `gap` property:

- `gap = "all_apps"`: no enforced MFA policy covers the user's normal sign-in to every app, so no app asks for a second factor. This is the hard case.
- `gap = "excluded_apps"`: an enforced MFA policy would cover the user for every app if it excluded no apps. The only way in without MFA is an app the policy excludes. The `excluded_apps` property lists those apps by name, or by ID when roadrecon has no name. With one baseline MFA policy, the common case, these are exactly the apps the user reaches without MFA.

CAPHound writes the edge in both cases, so it hides no gap. To keep only the hard cases, filter on `gap = "all_apps"`.

### When a policy covers a user

A policy covers a user for a scope only when all of these hold:

- It is enforced and requires MFA: state on and `requires_mfa`, the same test the other MFA queries use. Report-only and off policies never cover.
- Its app targeting covers the scope. For **Any app**, the policy must target all apps and exclude none, because one excluded app is a way in without MFA. For a named scope, the policy must target that app or all apps, and must not exclude it.
- It includes the user: as all users, directly, through a group (including nested groups), or through a directory role (including roles held through a role-assignable group).
- It excludes the user by none of those means.
- An attacker cannot avoid its conditions.

### Conditions

CAPHound reads conditions from the attacker's point of view:

- **Device platform**: the client asserts the platform, so an attacker can spoof it. Include All with no exclusion covers every platform and is not avoidable. Include All with an exclusion, or a list of specific platforms, is avoidable: the attacker claims a platform the policy does not cover.
- **Client app types**: an unset condition (the common case) or one set to all client apps catches every sign-in and is not avoidable. A specific subset is avoidable.
- **Locations**: an attacker avoids a policy scoped to specific locations by signing in from elsewhere. A policy on all locations that excludes some is avoidable only when the attacker owns an excluded location. An `AllTrusted` exclusion is avoidable when any owned location is trusted. Mark owned locations with `--owned-location`.
- **Device filter**: CAPHound keeps the filter mode. An include-mode filter applies only to matching devices, so the attacker uses a non-matching device. An exclude-mode filter applies to every device except matching ones. CAPHound reports it as avoidable too, because the attacker can often present a matching device, and the reason says so.
- **User actions, auth contexts, sign-in risk, user risk**: the policy parser sets `requires_mfa` false for these, so such a policy never covers a normal sign-in.

These choices are conservative. They can mark a policy that does cover as avoidable, which over-reports a gap instead of hiding one.

### Guests and disabled accounts

CAPHound handles guests from what the policy parser records. A `GuestsOrExternalUsers` clause neither includes nor excludes a member user. A guest (any `userType` other than Member) is included by a guests include and excluded by a guests exclude. CAPHound does not model the fine-grained guest-type bitmask.

Disabled accounts (`accountEnabled` false in roadrecon) get no `CANoMFA` edge, because an attacker cannot sign in with them. A user with no `accountEnabled` value counts as enabled.

## Queries

The [queries](queries/) folder holds 21 Cypher queries that find CA bypass paths, such as principals excluded from MFA policies, principals who can change those exclusions, and principals who can write CA policies. The leading `//` lines of each file describe what it finds. CAPHound uses them as the saved query description and keeps them in the saved query body, so they show when you open the query in the Cypher editor.

Queries 18 and 19 find tier zero users who reach an app scope without MFA, and paths to them from owned cloud principals. Query 21 is the hybrid version of query 19. Red teams usually own AD accounts rather than cloud accounts, so query 21 starts from an owned on-premises AD account and crosses `SyncedToEntraUser` into Entra.

BloodHound CE fails a query that names an edge kind it has never seen, with the error "unable to map kinds". A tenant can lack a CA edge kind, for example `CALocationExcludedFrom` when no policy excludes a named location. The queries therefore filter CA edge kinds with `type(r) IN [...]`, which returns no rows instead of an error. Three queries still name a CA edge kind directly:

- Queries 08 and 16 are shortest-path queries and name `CAExcludedFrom` and `CACanModify`.
- Query 20 names `CALocationExcludedFrom` in a pattern predicate.

For queries 08 and 16, "unable to map kinds" means the graph holds no edge of that kind, so there is nothing to find. For query 20, it means no policy excludes a named location. The error also stops the query's `AllTrusted` case from returning rows.

Queries 10 and 21 name AD edge kinds directly and need SharpHound (AD) data in the graph. In an Entra-only graph, BloodHound answers "unable to map kinds".

## Credits

- [CAPSlock](https://github.com/rbnroot/CAPSlock) by Lee Robinson ([rbnroot](https://github.com/rbnroot)), and the SpecterOps post [Stop the CAP: Making Entra ID Conditional Access Make Sense Offline](https://specterops.io/blog/2026/02/17/stop-the-cap-making-entra-id-conditional-access-make-sense-offline/).
- [ROADtools](https://github.com/dirkjanm/ROADtools) by Dirk-jan Mollema.

## Licence

GPL-3.0-or-later, the same as CAPSlock. See [LICENSE](LICENSE).
