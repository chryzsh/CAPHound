// Group bypass, remove case: who can remove members from a group that an enforced policy includes.
// Removing a user from such a group takes the user out of the policy's scope.
// Tier zero principals are left out: they control every group anyway, and query 06 covers them.
MATCH p=(c)-[:AZAddMembers|AZOwns|AddMember|GenericAll|GenericWrite|Owns|WriteOwner|WriteDacl]->(g)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAIncludedIn'] AND pol.state = 'on'
  AND NOT coalesce(c.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
