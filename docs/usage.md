# Using CAPHound

## Getting started

1. Collect the tenant with roadrecon. Any member user can do this.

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

- `roadrecon auth --help` lists other sign-in methods, such as `--device-code`.
- `caphound export --egress egress.csv` adds `CAEgressesFrom` edges from computers you control to the named locations they connect from. The CSV has the header `computer,ip`, and each computer is a SID or an FQDN, for example `WS01.CONTOSO.LOCAL,203.0.113.10`.
- `caphound export --owned-location "Office HQ"` marks a named location you control, by name or ID. Repeat it for several locations. The MFA coverage check then treats a policy that excludes that location as avoidable.
- `caphound icons --jwt <token>` uses a JWT instead of an API token. You can also set `BH_TOKEN_ID` and `BH_TOKEN_KEY`.
- `caphound icons --color` changes the icon colour.

## MFA coverage

A `CANoMFA` edge from a user to a `CAMFAScope` node means no enforced MFA policy that an attacker cannot avoid covers that user for that scope. BloodHound cannot compute this, because it needs every policy at once, so CAPHound computes it at export time. Disabled accounts get no edge.

CAPHound checks two scopes:

- **Any app**: the user reaches at least one app without MFA. It does not mean every app is open.
- **Azure management**: the user reaches the portal, ARM and `az` without MFA.

Each Any app edge has a `gap` property:

- `all_apps`: no enforced MFA policy covers the user's normal sign-in, so no app asks for a second factor.
- `excluded_apps`: an enforced MFA policy covers the user except for the apps it excludes. The `excluded_apps` property lists those apps.

Filter on `gap = "all_apps"` to remove the noise from blanket policies that exclude a few apps.

CAPHound treats these policy conditions as avoidable:

- A list of specific device platforms, or all platforms with an exclusion. The client asserts the platform.
- A specific subset of client app types.
- Specific locations. A location exclusion counts only when you own an excluded location (`--owned-location`), or own a trusted one and the policy excludes `AllTrusted`.
- A device filter, in include or exclude mode.

Report-only and off policies, and policies for user actions, auth contexts or risk only, never cover a user. When in doubt, CAPHound reports a gap rather than hiding one.

## Queries

The [queries](../queries/) folder holds the Cypher queries that find CA bypass paths. The `//` header of each file describes the query and stays in the saved query.

BloodHound CE fails a query that names an edge kind the graph does not hold, with the error "unable to map kinds". Most queries avoid this, but queries 08, 16 and 20 name a CA edge kind directly, so for them the error means there is nothing to find. Queries 10 and 21 need SharpHound (AD) data in the graph.
