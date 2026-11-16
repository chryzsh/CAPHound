// Holders of non tier zero roles that can reset the password of a user excluded from an enforced
// MFA policy, directly or through groups. A reset gives a password that signs in without MFA.
// A holder has the role active (AZHasRole) or is PIM eligible for it (AZRoleEligible).
// Resetting a synced user from Entra needs password writeback. Query 10 covers the AD side.
// The pattern starts at the policy. Written from the role holder, BloodHound walks every
// AZResetPassword edge first, and the query does not finish on a large tenant.
MATCH p=(pol:CAPolicy)<-[e]-(x)<-[:AZMemberOf*0..2]-(u:AZUser)<-[:AZResetPassword]-(r:AZRole)<-[:AZHasRole|AZRoleEligible]-(h)
WHERE type(e) IN ['CAExcludedFrom'] AND pol.state = 'on' AND pol.requires_mfa = true
  AND NOT coalesce(r.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
