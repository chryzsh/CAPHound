// Who can create, change, or delete CA policies: holders of Global Administrator, Security
// Administrator, or Conditional Access Administrator, directly or through groups, and service
// principals with the Graph permission Policy.ReadWrite.ConditionalAccess. Each writer has a
// CACanModify edge to every policy. Anyone here can turn off or rewrite any policy.
MATCH p=(h:AZBase)-[:AZMemberOf|AZHasRole|CACanModify*1..5]->(pol:CAPolicy)
RETURN p
