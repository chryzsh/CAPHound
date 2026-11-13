// Group bypass, add case: who can add members to a group that an enforced policy excludes.
// Tier zero principals are left out: they control every group anyway, and query 06 covers them.
MATCH p=(c)-[:AZAddMembers|AZOwns|AddMember|GenericAll|GenericWrite|Owns|WriteOwner|WriteDacl]->(g)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAExcludedFrom'] AND pol.state = 'on'
  AND NOT coalesce(c.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
