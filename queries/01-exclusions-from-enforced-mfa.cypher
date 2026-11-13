// Principals and locations excluded from enforced policies that require MFA.
// requires_mfa is true for Mfa, MfaAndChangePassword, or an authentication strength, unless the
// policy only covers a user action, an authentication context, or a sign-in or user risk level.
MATCH p=(x)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAExcludedFrom', 'CALocationExcludedFrom']
  AND pol.state = 'on' AND pol.requires_mfa = true
RETURN p
