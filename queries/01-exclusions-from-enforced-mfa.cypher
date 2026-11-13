// Principals and locations excluded from enforced policies that require MFA.
// requires_mfa is true for Mfa, MfaAndChangePassword, or an authentication strength.
MATCH p=(x)-[:CAExcludedFrom|CALocationExcludedFrom]->(pol:CAPolicy)
WHERE pol.state = 'on' AND pol.requires_mfa = true
RETURN p
