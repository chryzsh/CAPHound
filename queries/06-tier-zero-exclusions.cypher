// Tier zero principals excluded from an enforced MFA policy, directly, through group membership,
// or through a role. Of these edge kinds only CAExcludedFrom ends at a CAPolicy, so the last hop
// is always the exclusion. A password for one of these accounts can be enough to take over the tenant.
MATCH p=(t:AZBase)-[:AZMemberOf|AZHasRole|CAExcludedFrom*1..4]->(pol:CAPolicy)
WHERE t.system_tags CONTAINS 'admin_tier_0' AND pol.state = 'on' AND pol.requires_mfa = true
RETURN p
