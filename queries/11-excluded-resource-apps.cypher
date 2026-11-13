// Resource apps excluded from an enforced MFA policy. A user in scope can get a token for these
// apps with only a password. Check what each app exposes and which APIs accept its tokens.
MATCH p=(sp:AZServicePrincipal)-[r]->(pol:CAPolicy)
WHERE type(r) IN ['CAAppExcludedFrom'] AND pol.state = 'on' AND pol.requires_mfa = true
RETURN p
