# MFA coverage, updates and queries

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
- Client app types that leave out one of the four client app groups (browser, mobile apps and desktop clients, Exchange ActiveSync, other clients), through the include list or an exclusion. A list that covers all four groups is not avoidable.
- Specific locations. A location exclusion counts only when you own an excluded location (`--owned-location`), or own a trusted one and the policy excludes `AllTrusted`.
- A device filter, in include or exclude mode.

Report-only and off policies, and policies for user actions, auth contexts or risk only, never cover a user. When in doubt, CAPHound reports a gap rather than hiding one.

## Update CAPHound data in BloodHound

An upload only adds or updates nodes and edges. It deletes nothing. If a newer export no longer contains an edge, for example after a fix in CAPHound or a policy change, the old edge stays in the graph.

To remove the old edges, delete the CAPHound edge kinds and then upload the new export:

1. Delete the edges. You need the Administrator role in BloodHound.

   ```bash
   caphound clear --url http://127.0.0.1:8080 --token-id <id> --token-key <key>
   ```

   The command sends `POST /api/v2/clear-database` with this body:

   ```json
   {"deleteRelationships": ["CAIncludedIn", "CAExcludedFrom", "CAAppIncludedIn", "CAAppExcludedFrom", "CALocationIncludedIn", "CALocationExcludedFrom", "CAEgressesFrom", "CACanModify", "CANoMFA"]}
   ```

   BloodHound deletes only edges of these kinds. It deletes no nodes, so the AzureHound and SharpHound data stays.

2. Wait until BloodHound finishes the delete and the analysis that follows. `caphound clear` waits for you, up to `--timeout` seconds (default 600). BloodHound cancels any upload that is still in its queue when the delete starts.

3. Upload the new export.

Do not use `deleteSourceKinds` to remove CAPHound data. It deletes nodes, and it can delete nodes that are not from CAPHound:

- An early CAPHound prototype, from before the first commit in this repo, set `metadata.source_kind` to `CAPHound`. BloodHound adds the source kind to both ends of every edge in the file, so that upload gave the `CAPHound` kind to the AzureHound users, groups, roles and service principals that the edges point to. A delete of the `CAPHound` source kind then deletes those nodes too. BloodHound has no API to remove the kind from a node.
- Current exports set no source kind, so BloodHound counts the CAPHound nodes as sourceless. Source kind `0` deletes every sourceless node, not only the CAPHound nodes.

To check for AzureHound or SharpHound nodes with the `CAPHound` kind, run these two queries. Both must return no nodes.

```cypher
MATCH (n:AZBase) WHERE n:CAPHound RETURN n
MATCH (n:Base) WHERE n:CAPHound RETURN n
```

## Queries

The [queries](../queries/) folder holds the Cypher queries that find CA bypass paths. The `//` header of each file describes the query and stays in the saved query.

BloodHound CE fails a query that names an edge kind the graph does not hold, with the error "unable to map kinds". Most queries avoid this, but queries 08 and 16 name a CA edge kind directly, so for them the error means there is nothing to find. Queries 10 and 21 need SharpHound (AD) data in the graph.
