// Group bypass, remove case: who can remove members from a group that an enforced policy includes.
// Removing a user from such a group takes the user out of the policy's scope.
// Tier zero principals are left out: they control every group anyway, and query 06 covers them.
// Only Entra groups and direct control are matched.
MATCH p=(c)-[:AZAddMembers|AZOwns]->(g:AZGroup)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAIncludedIn'] AND pol.state = 'on'
  AND NOT coalesce(c.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
