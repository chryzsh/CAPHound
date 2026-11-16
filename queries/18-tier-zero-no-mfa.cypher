// Tier zero users an attacker can sign in as without MFA: a CANoMFA edge to an app scope they
// reach with no enforced MFA policy. A password for one of these accounts can take over the tenant.
// CANoMFA is filtered with type(r) IN [...] so a tenant where every user is covered returns no rows
// instead of "unable to map kinds".
// On the Any app scope the CANoMFA edge has a gap property. gap = 'all_apps' means no enforced MFA
// policy covers a normal sign-in at all; gap = 'excluded_apps' means the user is covered except for
// the apps in the edge's excluded_apps list, a softer gap. Add `AND r.gap = 'all_apps'` to the
// WHERE to keep only the hard cases.
MATCH p=(u:AZUser)-[r]->(s:CAMFAScope)
WHERE type(r) IN ['CANoMFA']
  AND coalesce(u.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
