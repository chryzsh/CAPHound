// Group bypass, add case: who can add members to a group that an enforced policy excludes.
// Tier zero principals are left out: they control every group anyway, and query 06 covers them.
// Only Entra groups and direct control are matched. Query 08 follows multi-hop paths and Graph
// app permissions.
MATCH p=(c)-[:AZAddMembers|AZOwns]->(g:AZGroup)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAExcludedFrom'] AND pol.state = 'on'
  AND NOT coalesce(c.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
