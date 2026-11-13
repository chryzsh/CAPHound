// Location bypass: computers whose egress IP is inside a location that an enforced policy excludes.
// CAEgressesFrom edges exist only after an export with --egress. BloodHound CE fails a query that
// names an edge kind it has never seen ("unable to map kinds"), so this query filters with
// type(r) IN [...] and returns no rows instead of an error when no egress data is loaded.
MATCH p=(c:Computer)-[r]->(l:CANamedLocation)-[:CALocationExcludedFrom]->(pol:CAPolicy)
WHERE type(r) IN ['CAEgressesFrom'] AND pol.state = 'on'
RETURN p
