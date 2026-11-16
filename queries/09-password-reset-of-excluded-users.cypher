// Holders of non tier zero roles that can reset the password of a user excluded from an enforced
// MFA policy, directly or through groups. A reset gives a password that signs in without MFA.
// A holder has the role active (AZHasRole) or is PIM eligible for it (AZRoleEligible).
// Resetting a synced user from Entra needs password writeback. Query 10 covers the AD side.
MATCH p=(h)-[:AZHasRole|AZRoleEligible]->(r:AZRole)-[:AZResetPassword]->(u:AZUser)-[:AZMemberOf*0..2]->(x)-[e]->(pol:CAPolicy)
WHERE type(e) IN ['CAExcludedFrom'] AND pol.state = 'on' AND pol.requires_mfa = true
  AND NOT coalesce(r.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
