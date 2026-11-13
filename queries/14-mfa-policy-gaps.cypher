// Policies that require MFA but do not apply everywhere: not enforced (report-only or off), or
// enforced but excluding all trusted locations (AllTrusted). Returns policy nodes only.
MATCH (pol:CAPolicy)
WHERE pol.requires_mfa = true
  AND (pol.state IN ['report-only', 'off'] OR 'exclude_locations:AllTrusted' IN pol.special_values)
RETURN pol
