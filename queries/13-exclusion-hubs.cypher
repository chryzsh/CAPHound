// Principals excluded from three or more enforced policies, with all their enforced exclusions.
// These are often break-glass accounts or catch-all exclusion groups. Control of one of them
// skips several policies at once.
MATCH (x)-[:CAExcludedFrom]->(p0:CAPolicy)
WHERE p0.state = 'on'
WITH x, count(p0) AS n
WHERE n >= 3
MATCH p=(x)-[:CAExcludedFrom]->(pol:CAPolicy)
WHERE pol.state = 'on'
RETURN p
