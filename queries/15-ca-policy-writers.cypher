// Who can create, change, or delete CA policies: holders of Global Administrator, Security
// Administrator, or Conditional Access Administrator, directly or through groups, and service
// principals with the Graph permission Policy.ReadWrite.ConditionalAccess. Each writer has a
// CACanModify edge to every policy. Anyone here can turn off or rewrite any policy.
// A holder has the role active (AZHasRole) or is PIM eligible for it (AZRoleEligible, which
// AzureHound collects). An eligible holder must activate the role first.
MATCH p=(h:AZBase)-[:AZMemberOf|AZHasRole|AZRoleEligible*0..4]->(w)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CACanModify']
RETURN p
