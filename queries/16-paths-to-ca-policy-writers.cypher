// Shortest paths from non tier zero users and service principals to a role or service principal
// with CACanModify, that is, to rewriting CA policies. Follows group membership, active and PIM
// eligible role assignments (AZHasRole, AZRoleEligible), role grants such as AZMGGrantRole, and
// control of apps and service principals. Each path also shows the CACanModify edges from the
// writer to the policies it can change. Can take 30 seconds or more on a large tenant.
// This query names CACanModify directly, so BloodHound CE answers "unable to map kinds" when the
// graph holds no CACanModify edge. That means there is nothing to find.
MATCH p=allShortestPaths((s:AZBase)-[:AZMemberOf|AZHasRole|AZRoleEligible|AZAddMembers|AZOwns|AZAddOwner|AZAddSecret|AZMGAddMember|AZMGAddOwner|AZMGAddSecret|AZRunsAs|AZResetPassword|AZMGGrantRole*1..6]->(w:AZBase))
WHERE (s:AZUser OR s:AZServicePrincipal)
  AND NOT coalesce(s.system_tags, '') CONTAINS 'admin_tier_0'
  AND (w)-[:CACanModify]->(:CAPolicy)
  AND s <> w
WITH p, w
LIMIT 1000
MATCH q=(w)-[:CACanModify]->(:CAPolicy)
RETURN p, q
