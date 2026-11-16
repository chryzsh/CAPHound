// Owned-location bypass: an enforced MFA policy an attacker avoids with a named location they
// control. Two cases: the policy excludes an owned named location, or it excludes all trusted
// locations (AllTrusted, which has no edge) while an owned location is trusted. Mark owned
// locations with caphound export --owned-location. Returns the owned location and the policy.
// This names CALocationExcludedFrom directly, so BloodHound CE answers "unable to map kinds" when
// the graph holds no location-exclusion edge. That means there is nothing to find for the first case.
MATCH (owned:CANamedLocation)
WHERE owned.owned = true
MATCH (pol:CAPolicy)
WHERE pol.state = 'on' AND pol.requires_mfa = true
  AND ( (owned)-[:CALocationExcludedFrom]->(pol)
     OR (owned.trusted = true AND 'exclude_locations:AllTrusted' IN pol.special_values) )
RETURN owned, pol
