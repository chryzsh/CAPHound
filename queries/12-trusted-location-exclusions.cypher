// Trusted named locations excluded from an enforced MFA policy. Sign-ins from these IP ranges or
// countries skip MFA, so a foothold or proxy inside one is a bypass. A policy that excludes all
// trusted locations with the AllTrusted value has no edge; query 14 lists those policies.
MATCH p=(l)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CALocationExcludedFrom']
  AND l.trusted = true AND pol.state = 'on' AND pol.requires_mfa = true
RETURN p
