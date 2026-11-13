// Hybrid path: non tier zero AD principals that control an on-premises user synced to an Entra
// user excluded from an enforced MFA policy, directly or through groups. A password reset in AD
// syncs to Entra, and the account then signs in to the cloud without MFA.
MATCH p=(c)-[:GenericAll|GenericWrite|ForceChangePassword|Owns|WriteDacl|WriteOwner|AllExtendedRights|AddKeyCredentialLink]->(:User)-[:SyncedToEntraUser]->(:AZUser)-[:AZMemberOf*0..2]->(x)-[e]->(pol:CAPolicy)
WHERE type(e) IN ['CAExcludedFrom'] AND pol.state = 'on' AND pol.requires_mfa = true
  AND NOT coalesce(c.system_tags, '') CONTAINS 'admin_tier_0'
RETURN p
