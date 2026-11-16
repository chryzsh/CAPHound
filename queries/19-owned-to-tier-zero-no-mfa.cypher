// Shortest paths from an owned Entra object to a tier zero user that reaches an app scope without
// MFA (CANoMFA), plus that CANoMFA edge. Taking over the account gives a tenant takeover with no
// second factor. Owned is the BloodHound Owned asset group (Tag_Owned); in BloodHound CE 9.x
// owned objects carry that kind, not an 'owned' system tag. The start is any owned Entra node,
// mostly users and service principals. The owned check must be the only filter on the start
// node: with an added (s:AZUser OR s:AZServicePrincipal) BloodHound no longer starts the search
// at the owned nodes, and the query takes minutes on a large tenant. The path length is bounded
// to five hops. The second MATCH names CANoMFA only after a tier zero user with such an edge is
// found, so it never errors with "unable to map kinds".
// This query follows only Entra edges from owned cloud objects. For owned on-premises AD
// accounts (the common red team case), use query 21, which crosses SyncedToEntraUser into Entra.
MATCH p=allShortestPaths((s:AZBase)-[:AZMemberOf|AZHasRole|AZRoleEligible|AZAddMembers|AZOwns|AZAddOwner|AZAddSecret|AZMGAddMember|AZMGAddOwner|AZMGAddSecret|AZRunsAs|AZResetPassword|AZMGGrantRole|AZMGGrantAppRoles*1..5]->(t:AZUser))
WHERE s:Tag_Owned
  AND coalesce(t.system_tags, '') CONTAINS 'admin_tier_0'
  AND s <> t
WITH p, t
LIMIT 1000
MATCH q=(t)-[r]->(sc:CAMFAScope)
WHERE type(r) IN ['CANoMFA']
RETURN p, q
