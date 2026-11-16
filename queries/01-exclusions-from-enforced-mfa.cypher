// Users, groups, roles and service principals excluded from an enforced policy that requires MFA.
// A password for an excluded account, or for a member of an excluded group or role, skips that policy.
// requires_mfa is true for Mfa, MfaAndChangePassword, or an authentication strength, unless the
// policy only covers a user action, an authentication context, or a sign-in or user risk level.
// Named locations are not shown here. Query 12 lists the excluded locations.
MATCH p=(x)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAExcludedFrom']
  AND pol.state = 'on' AND pol.requires_mfa = true
RETURN p
