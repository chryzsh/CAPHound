// Group bypass, remove case: who can remove members from a group that an enforced policy includes.
// Removing a user from such a group takes the user out of the policy's scope.
// Each hit is two paths: the group with its policy, and the principal with what gives it control.
// AZAddMembers and AZOwns are direct control of the group. BloodHound post-processing already
// gives AZAddMembers to active holders of the Entra roles that can change group members. This query
// also matches principals that are only PIM eligible for one of those roles, through the
// AZRoleEligible edge that AzureHound collects. CAPHound does not write that edge. That path
// ends at the role, in the tenant of the group. The role lists are template IDs taken from
// BloodHound packages/go/analysis/azure/post.go at commit 4c2330396d2b. First list, any group:
// Global Administrator, Privileged Role Administrator. Second list, only groups that are not
// role-assignable: Groups Administrator, Directory Writers, Identity Governance Administrator,
// User Administrator, Intune Administrator, Knowledge Administrator, Knowledge Manager.
// A group that is eligible for a role shows as the principal. Its members are not expanded.
// Tier zero principals are left out: they control every group anyway, and query 06 covers them.
// Only Entra groups and direct control are matched.
MATCH p=(g:AZGroup)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAIncludedIn'] AND pol.state = 'on'
MATCH q=(c)-[:AZAddMembers|AZOwns|AZRoleEligible]->(x)
WHERE NOT coalesce(c.system_tags, '') CONTAINS 'admin_tier_0'
  AND (x = g
    OR (x.tenantid = g.tenantid
      AND x.templateid IN ['62e90394-69f5-4237-9190-012177145e10', 'e8611ab8-c189-46e8-94e1-60213ab1f814'])
    OR (x.tenantid = g.tenantid AND coalesce(g.isassignabletorole, false) = false
      AND x.templateid IN ['fdd7a751-b60b-444a-984c-02652fe8fa1c', '9360feb5-f418-4baa-8175-e2a00bac4301', '45d8d3c5-c802-45c6-b32a-1d70b5e1e86e', 'fe930be7-5e62-47db-91af-98c3a49a38b1', '3a2c62db-5318-420d-8d74-23affee5d9d5', 'b5a8dcf3-09d5-43a9-a639-8e29ef291470', '744ec460-397e-42ad-a462-8b3f9747a02c']))
RETURN p, q
