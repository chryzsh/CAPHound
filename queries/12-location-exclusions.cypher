// Named locations excluded from an enforced MFA policy, trusted or not. Sign-ins from these IP
// ranges or countries skip the policy, so a foothold or proxy inside one is a bypass. An explicit
// exclusion works the same for a trusted and an untrusted location. The trusted property on the
// location node only matters for policies that exclude all trusted locations (AllTrusted). Those
// policies have no edge. Query 14 lists them.
// Query 01 lists the excluded users, groups, roles and service principals.
MATCH p=(l)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CALocationExcludedFrom']
  AND pol.state = 'on' AND pol.requires_mfa = true
RETURN p
