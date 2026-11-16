// Shortest paths from non tier zero users and service principals to control of a group that an
// enforced MFA policy excludes. Adding yourself to the group removes MFA. Unlike query 02, this
// follows multi-hop paths and Graph app permissions such as AZMGAddMember. AZMemberOf is left out
// so plain members of the group do not show up, which also skips roles assigned through groups.
// Roles: BloodHound post-processing gives AZAddMembers straight to active holders of the roles
// that can add group members, so those are one hop. AZHasRole and AZRoleEligible (PIM eligible,
// collected by AzureHound) lead to a role, and from there only edges that start at the role continue,
// such as AZResetPassword and AZAddOwner. BloodHound has no edge from a role to a group, so a
// principal that is only eligible for a role that can add group members has no path here.
// Query 02 lists those.
// This query names CAExcludedFrom directly, so BloodHound CE answers "unable to map kinds" when the
// graph holds no CAExcludedFrom edge. That means there is nothing to find.
MATCH p=allShortestPaths((s:AZBase)-[:AZHasRole|AZRoleEligible|AZAddMembers|AZOwns|AZAddOwner|AZAddSecret|AZMGAddMember|AZMGAddOwner|AZMGAddSecret|AZRunsAs|AZResetPassword|AZMGGrantAppRoles|AZMGGrantRole*1..]->(g:AZGroup))
WHERE (s:AZUser OR s:AZServicePrincipal)
  AND NOT coalesce(s.system_tags, '') CONTAINS 'admin_tier_0'
  AND (g)-[:CAExcludedFrom]->(:CAPolicy {state: 'on', requires_mfa: true})
RETURN p
LIMIT 1000
