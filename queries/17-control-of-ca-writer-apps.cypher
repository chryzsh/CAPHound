// Service principals with the Graph permission Policy.ReadWrite.ConditionalAccess, and who can add
// a secret or an owner to them or to their app registration. A new secret gives app-only access
// that can rewrite every CA policy. Tier zero principals are included.
MATCH p=(a:AZBase)-[:AZAddSecret|AZAddOwner|AZMGAddSecret|AZMGAddOwner|AZOwns]->(x)-[:AZRunsAs*0..1]->(sp:AZServicePrincipal)
WHERE (sp)-[:CACanModify]->(:CAPolicy)
RETURN p
LIMIT 1000
