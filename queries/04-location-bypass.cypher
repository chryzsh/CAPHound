// Location bypass: computers whose egress IP is inside a location that an enforced policy excludes.
// CAEgressesFrom edges exist only after an export with --egress. BloodHound CE fails a query that
// names an edge or node kind it has never seen ("unable to map kinds"), so this query filters with
// type(r) IN [...] and returns no rows instead of an error when no egress data is loaded.
// Without --egress, query 20 finds the same bypass from named locations marked with --owned-location.
MATCH p=(c:Computer)-[r]->(l)-[x]->(pol:CAPolicy)
WHERE type(r) IN ['CAEgressesFrom'] AND type(x) IN ['CALocationExcludedFrom'] AND pol.state = 'on'
RETURN p
