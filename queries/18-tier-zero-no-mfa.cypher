// Tier zero users an attacker can sign in as without MFA: a CANoMFA edge to an app scope they
// reach with no enforced MFA policy. A password for one of these accounts can take over the tenant.
// CANoMFA is filtered with type(r) IN [...] so a tenant where every user is covered returns no rows
// instead of "unable to map kinds".
MATCH p=(u:AZUser)-[r]->(s:CAMFAScope)
WHERE type(r) IN ['CANoMFA']
  AND coalesce(u.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
