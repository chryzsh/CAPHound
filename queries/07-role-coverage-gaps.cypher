// Role holders whose role appears in CA policies but in no enforced policy that requires MFA.
// Someone put the role in CA scope on purpose, so a missing MFA policy for it is likely a gap, for
// example an MFA policy left in report-only. Check whether an all-users MFA policy still covers them.
// Holders are direct, or members of a group that holds the role, up to two levels of nesting.
// The first part collects the roles that an enforced MFA policy includes.
MATCH (c:AZRole)-[e]->(m:CAPolicy)
WHERE type(e) IN ['CAIncludedIn'] AND m.state = 'on' AND m.requires_mfa = true
WITH collect(c) AS covered
MATCH p=(h)-[:AZMemberOf|AZHasRole*1..3]->(r:AZRole)-[i]->(pol:CAPolicy)
WHERE type(i) IN ['CAIncludedIn'] AND NOT r IN covered
RETURN p
