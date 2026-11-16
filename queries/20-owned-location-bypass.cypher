// Owned-location bypass: an enforced MFA policy an attacker avoids with a named location they
// control. Mark owned locations with caphound export --owned-location. Two cases:
// 1. The policy excludes an owned named location. Returned as the path p, so BloodHound draws the
//    CALocationExcludedFrom edge from the location to the policy.
// 2. The policy excludes all trusted locations (AllTrusted) and an owned location is trusted.
//    AllTrusted has no edge, so the location (loc) and the policy (trusted) come back as two
//    nodes with no edge between them.
// The edge kind is filtered with type(r) IN [...], so the query does not fail with "unable to map
// kinds" when the graph holds no location-exclusion edge, and case 2 still returns its rows.
// When a location is marked owned but neither case matches, BloodHound returns an empty graph.
MATCH (owned:CANamedLocation)
WHERE owned.owned = true
OPTIONAL MATCH p=(owned)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CALocationExcludedFrom'] AND pol.state = 'on' AND pol.requires_mfa = true
OPTIONAL MATCH (loc:CANamedLocation), (trusted:CAPolicy)
WHERE loc = owned AND loc.trusted = true AND trusted.state = 'on' AND trusted.requires_mfa = true
  AND 'exclude_locations:AllTrusted' IN trusted.special_values
RETURN p, loc, trusted
