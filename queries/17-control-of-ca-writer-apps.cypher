// Service principals with the Graph permission Policy.ReadWrite.ConditionalAccess, and who can add
// a secret or an owner to them or to their app registration. A new secret gives app-only access
// that can rewrite every CA policy. Tier zero principals are included.
MATCH p=(a:AZBase)-[:AZAddSecret|AZAddOwner|AZMGAddSecret|AZMGAddOwner|AZOwns]->(x)-[:AZRunsAs*0..1]->(sp:AZServicePrincipal)
MATCH (sp)-[r]->(:CAPolicy)
WHERE type(r) IN ['CACanModify']
RETURN DISTINCT p
LIMIT 1000
