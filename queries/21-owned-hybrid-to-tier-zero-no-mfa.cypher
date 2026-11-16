// Hybrid shortest paths from an owned on-premises AD principal to a tier zero Entra user that
// reaches an app scope without MFA (CANoMFA), plus that CANoMFA edge. Red teams usually own AD
// accounts, not cloud accounts, so this is the on-prem entry to the cloud takeover query 19 finds
// from owned cloud principals. The path starts at an owned AD node (s:Base) and must cross into
// Entra over SyncedToEntraUser, either early (an owned synced user, then Entra control edges) or
// late (AD control of the tier zero user's own on-prem account, which then syncs). Taking over the
// on-prem account is a tenant takeover with no second factor.
//
// Sync caveat: resetting the AD password gives a cloud sign-in only when the tenant uses
// pass-through authentication or federation, or after password hash sync next runs. With PHS the
// new hash reaches Entra within minutes; with PTA or federation the cloud password is the AD one at
// once. AddKeyCredentialLink (shadow credentials) and control of the AD account object work the
// same way once the identity is synced.
//
// Separate from query 19: query 19 starts at owned AZUser or AZServicePrincipal and follows only
// Entra edges, so it never sees an owned AD account. Starting at s:Base here forces the path to
// reach the AZUser through SyncedToEntraUser (the only AD-to-Entra edge), so query 21 never
// duplicates query 19's cloud-only paths. BloodHound CE has no list comprehensions or any()
// predicate over a var-length path, so the AD-start label is how the SyncedToEntraUser hop is
// required.
//
// Needs SharpHound (AD) data. The pattern names AD edge kinds directly; in an Entra-only graph
// those kinds are absent and BloodHound answers "unable to map kinds". HasSession and AdminTo are
// left out on purpose: they are credential-theft-by-presence edges, not direct control of the
// synced account, and they explode the search; add them if you want that breadth. allShortestPaths
// and the *1..5 bound keep it fast. The second MATCH names CANoMFA only after a tier zero user with
// such an edge is found, so it never errors with "unable to map kinds".
MATCH p=allShortestPaths((s:Base)-[:MemberOf|GenericAll|GenericWrite|ForceChangePassword|Owns|WriteDacl|WriteOwner|AllExtendedRights|AddMember|AddSelf|AddKeyCredentialLink|SyncedToEntraUser|AZMemberOf|AZHasRole|AZRoleEligible|AZAddMembers|AZOwns|AZAddOwner|AZAddSecret|AZMGAddMember|AZMGAddOwner|AZMGAddSecret|AZRunsAs|AZResetPassword|AZMGGrantRole|AZMGGrantAppRoles*1..5]->(t:AZUser))
WHERE s:Tag_Owned
  AND coalesce(t.system_tags, '') CONTAINS 'admin_tier_0'
  AND s <> t
WITH p, t
LIMIT 1000
MATCH q=(t)-[r]->(sc:CAMFAScope)
WHERE type(r) IN ['CANoMFA']
RETURN p, q
