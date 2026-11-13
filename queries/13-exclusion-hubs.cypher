// Principals excluded from three or more enforced policies, with all their enforced exclusions.
// These are often break-glass accounts or catch-all exclusion groups. Control of one of them
// skips several policies at once.
MATCH (x)-[r0]->(p0:CAPolicy)
WHERE type(r0) IN ['CAExcludedFrom'] AND p0.state = 'on'
WITH x, count(p0) AS n
WHERE n >= 3
MATCH p=(x)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAExcludedFrom'] AND pol.state = 'on'
RETURN p
