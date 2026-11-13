// Users excluded from an enforced MFA policy through group membership, up to three levels of nesting.
// Query 01 shows the excluded group. This query shows the users it lets skip MFA, including members
// of nested groups that are easy to miss when you read the policy. Tier zero users are left out,
// because query 06 covers them.
MATCH p=(u:AZUser)-[:AZMemberOf*1..3]->(g:AZGroup)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAExcludedFrom'] AND pol.state = 'on' AND pol.requires_mfa = true
  AND NOT coalesce(u.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
