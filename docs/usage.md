# MFA coverage and queries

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

## Queries

The [queries](../queries/) folder holds the Cypher queries that find CA bypass paths. The `//` header of each file describes the query and stays in the saved query.

BloodHound CE fails a query that names an edge kind the graph does not hold, with the error "unable to map kinds". Most queries avoid this, but queries 08 and 16 name a CA edge kind directly, so for them the error means there is nothing to find. Queries 10 and 21 need SharpHound (AD) data in the graph.
