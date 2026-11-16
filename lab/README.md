# CAPHound demo lab

These scripts add a small set of Conditional Access (CA) misconfigurations to a lab Entra tenant and its synced AD. The CAPHound queries in `../queries` then return small results that fit in a screenshot. Use a lab tenant only. Once enabled, the MFA policies apply to every user who is not excluded, so those users must register for MFA.

## What the setup adds

| Object | Setup | Query |
|--------|-------|-------|
| `grp-break-glass` | Holds the admin who runs setup, plus each `--exclude-user`. Every policy excludes it, and also excludes these admins by user ID. The admins are tier zero. | 06, 13 |
| `grp-mfa-exclusion` | Excluded from CA001, CA002, CA010 and CA040. Owner: `demo.bob`. Members: `grp-contractors` and the synced AD user. | 01, 02, 05, 08, 13 |
| `grp-contractors` | Nested in `grp-mfa-exclusion`. Member: `demo.alice`. | 05, 09 |
| `grp-it-admins` | Included in CA020. Owner: `demo.frank`. Member: `demo.erin`. The owner can remove members from the group, which takes them out of CA020. | 03 |
| `demo.carol` | Helpdesk Administrator. Can reset the password of `demo.alice`. | 09 |
| `demo.frank` | Exchange Administrator. That role is only in CA021, which is report-only. Owner of `grp-it-admins`. | 03, 07 |
| `demo.erin` | Owner of `app-ca-automation`. Member of `grp-it-admins`. | 03, 15, 16, 17 |
| `app-ca-automation` | App registration and service principal. Has the Graph application permissions `Policy.ReadWrite.ConditionalAccess` and `Policy.Read.All`, with admin consent. | 15, 16, 17 |
| `app-legacy-portal` | Resource app excluded from CA001. Owner of the app and its service principal: `demo.bob`. The service principal holds Privileged Authentication Administrator, which can reset the password of any user, Global Administrators included. In BloodHound: `demo.bob` -AZOwns-> service principal -AZHasRole-> role -AZResetPassword-> each Global Administrator. `demo.bob` stays outside tier zero. | 11, 19 |
| `LOC Office HQ` | Trusted IP named location (`--trusted-cidr`) excluded from CA002. With an egress file that maps an AD computer to an IP in that range, query 04 shows the computer. | 04, 12, 20 |
| `demo.dave` (AD) | User in a synced OU. In Entra it is a member of `grp-mfa-exclusion`. | 10 |
| `demo.helpdesk` (AD) | Regular user outside the sync scope. Has Reset Password (ForceChangePassword) on `demo.dave`. | 10 |

Policies:

| Policy | State | Notes |
|--------|-------|-------|
| CA001 Require MFA for all users | On | Excludes break-glass, exclusion group, Directory Synchronization Accounts, `app-legacy-portal` |
| CA002 Require MFA outside trusted network | On | Excludes `LOC Office HQ` |
| CA010 Block legacy authentication | On | Exchange ActiveSync and other clients |
| CA020 Require MFA for admins | On | Global, Security, CA, User and Helpdesk Administrator, and the group `grp-it-admins` |
| CA021 Require MFA for Exchange admins | Report-only | Query 14 |
| CA030 Require compliant device for admins | Report-only | Compliant device |
| CA040 Require MFA for Azure management | On | Windows Azure Service Management API |

Every policy excludes the admins by user ID and the break-glass group. The policies that target all users also exclude the Directory Synchronization Accounts role, so sync keeps working. Grant controls are built-in `mfa`, `block` or `compliantDevice` only. No policy uses an authentication strength.

## Requirements

- A Global Administrator in the lab tenant.
- A Microsoft Graph delegated token with `Policy.ReadWrite.ConditionalAccess`, `Policy.Read.All`, `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, `Group.ReadWrite.All`, `User.ReadWrite.All` and `RoleManagement.ReadWrite.Directory`. The Microsoft Graph PowerShell client (`14d82eec-204b-4c2f-b7e8-296a70dab67e`) can request these.
- For query 10: a domain controller and Entra Connect Sync that syncs an OU you choose.
- Python with `requests`. The CAPHound venv has it.

## Run the setup

1. On a domain controller, create the AD users and the ACL. `-SyncedOU` must be an OU that Entra Connect syncs. The script creates the child OU `CAPHoundDemo` in it.

   ```powershell
   .\caphound_lab_ad.ps1 -Mode Setup -SyncedOU "OU=Lab,DC=contoso,DC=com"
   ```

2. On the Entra Connect server, start a sync and wait until `demo.dave` is in Entra:

   ```powershell
   Start-ADSyncSyncCycle -PolicyType Delta
   ```

Run every command below from the CAPHound repository root. The script uses the CAPHound venv in `.venv`, and reads and writes `caphound-lab-manifest.json` in the current folder (`--manifest` changes the path).

3. Get a Graph token as the admin:

   ```bash
   roadtx gettokens --device-code -c 14d82eec-204b-4c2f-b7e8-296a70dab67e \
     -r https://graph.microsoft.com -f lab.roadtools_auth
   ```

4. Review the policy bodies first. `dry-run` makes GET calls only and prints the JSON that setup would send:

   ```bash
   .venv/bin/python lab/caphound_lab.py dry-run \
     --tenant contoso.onmicrosoft.com --admin-upn admin@contoso.onmicrosoft.com \
     --token-file lab.roadtools_auth \
     --exclude-user breakglass@contoso.onmicrosoft.com \
     --synced-user demo.dave@contoso.onmicrosoft.com --out review.json
   ```

5. Run the setup. It creates every object, and creates all policies in report-only. Pass the same `--exclude-user` values to every mode.

   ```bash
   .venv/bin/python lab/caphound_lab.py setup \
     --tenant contoso.onmicrosoft.com --admin-upn admin@contoso.onmicrosoft.com \
     --token-file lab.roadtools_auth \
     --trusted-cidr 203.0.113.0/24 \
     --synced-user demo.dave@contoso.onmicrosoft.com \
     --exclude-user breakglass@contoso.onmicrosoft.com
   ```

   The script records the ID of each object it creates in `caphound-lab-manifest.json`. Run it again to fix drift. It finds existing objects by name.

6. Check the policies. `check` reads back every policy. It fails if a policy does not exclude each admin and the break-glass group, if a policy uses an authentication strength, or if the break-glass group is missing an admin:

   ```bash
   .venv/bin/python lab/caphound_lab.py check --tenant contoso.onmicrosoft.com \
     --admin-upn admin@contoso.onmicrosoft.com --token-file lab.roadtools_auth \
     --exclude-user breakglass@contoso.onmicrosoft.com
   ```

7. Turn on one policy at a time, in this order: CA010, CA040, CA001, CA002, CA020. After each one, refresh the token and confirm that the admin can still call Graph. If that fails, set the policy back to report-only with `disable --policy <name>`. CA021 and CA030 stay in report-only.

   ```bash
   .venv/bin/python lab/caphound_lab.py enable --policy "CA010 Block legacy authentication" \
     --tenant contoso.onmicrosoft.com --admin-upn admin@contoso.onmicrosoft.com \
     --token-file lab.roadtools_auth --exclude-user breakglass@contoso.onmicrosoft.com
   ```

## Collect

Collect all three sources at the same time, so that the IDs agree.

For query 04, write `egress.csv` with one AD computer and an IP inside `--trusted-cidr`. Name the computer as SharpHound does, as an upper-case FQDN:

```csv
computer,ip
WS01.CONTOSO.COM,203.0.113.10
```

```bash
# Azure CLI client: Microsoft blocks the old Azure AD PowerShell client from AAD Graph
roadrecon auth --device-code -c 04b07795-8ddb-461a-bbee-02f9e1bf7b46 -f rr.roadtools_auth
roadrecon gather -f rr.roadtools_auth -d roadrecon.db
.venv/bin/caphound export --db roadrecon.db --egress egress.csv --owned-location "LOC Office HQ" -o caphound.json
# AzureHound redeems -r as Azure PowerShell, so get the refresh token for that client
roadtx gettokens --device-code -c 1950a258-227b-4e31-a9cf-717495945fc2 -r https://graph.microsoft.com -f ah.roadtools_auth
azurehound list -r <refresh token from ah.roadtools_auth> -t contoso.onmicrosoft.com -o azurehound.json
SharpHound.exe -c All                 # or bloodhound-ce-python -c All
```

A refresh token only works with the client it was issued to, so sign in once per tool. bloodhound-ce-python needs LDAPS when the DC requires LDAP signing.

Upload the AzureHound and SharpHound data to BloodHound CE first. Wait for ingest, then upload `caphound.json`. Query 10 needs both AzureHound and SharpHound data, because BloodHound draws `SyncedToEntraUser` from the synced user's on-premises SID.

Queries 19 and 20 start from owned principals. For query 19, mark `demo.bob` as owned in BloodHound CE: add it to the Owned tag, for example with an object ID selector. The query then returns `demo.bob` -> `app-legacy-portal` -> Privileged Authentication Administrator -> each Global Administrator, plus the CANoMFA edges of those admins. `--owned-location` makes `LOC Office HQ` an owned location for query 20.

## Remove everything

```bash
.venv/bin/python lab/caphound_lab.py teardown --tenant contoso.onmicrosoft.com \
  --admin-upn admin@contoso.onmicrosoft.com --token-file lab.roadtools_auth [--purge]
```

```powershell
.\caphound_lab_ad.ps1 -Mode Teardown -SyncedOU "OU=Lab,DC=contoso,DC=com"
```

Teardown deletes the policies first, then the named location, apps, role assignments, users and groups. It uses the manifest and falls back to the object names. `--purge` also removes the deleted objects from the Entra recycle bin. After the AD teardown, the next sync deletes `demo.dave` from Entra.
