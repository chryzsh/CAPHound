// Tier zero principals excluded from an enforced MFA policy, directly, through group membership,
// or through a role: up to three membership or role hops, then the exclusion.
// A password for one of these accounts can be enough to take over the tenant.
MATCH p=(t:AZBase)-[:AZMemberOf|AZHasRole*0..3]->(x)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAExcludedFrom']
  AND t.system_tags CONTAINS 'admin_tier_0' AND pol.state = 'on' AND pol.requires_mfa = true
RETURN p
