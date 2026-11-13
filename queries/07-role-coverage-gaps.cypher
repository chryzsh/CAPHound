// Role holders whose role appears in CA policies but in no enforced policy that requires MFA.
// Someone put the role in CA scope on purpose, so a missing MFA policy for it is likely a gap, for
// example an MFA policy left in report-only. Check whether an all-users MFA policy still covers them.
MATCH p=(h)-[:AZHasRole]->(r:AZRole)-[:CAIncludedIn]->(pol:CAPolicy)
WHERE NOT (r)-[:CAIncludedIn]->(:CAPolicy {state: 'on', requires_mfa: true})
RETURN p
