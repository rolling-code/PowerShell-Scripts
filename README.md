# PowerShell-Scripts
A collection of PowerShell scripts and Python utilities for security validation, administration, reporting, Microsoft Entra ID, Azure, Microsoft 365, and on-premises Active Directory.

## Folder Structure

Entries with documentation in this README jump to the corresponding section below. Entries without a dedicated description open the source file directly.

- **PowerShell-Scripts/**
  - **[Folder: generic/](#section-generic-directory)**
    - [Help](#base64toolps1) | [Base64Tool.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Base64Tool.ps1)
    - [Help](#test-feeds3ps1) | [Test-Feeds3.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Test-Feeds3.ps1)
    - [Help](#set-edgepqcmodeps1) | [Set-EdgePqcMode.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Set-EdgePqcMode.ps1)
    - [Help](#check-artexsetupps1) | [Check-ArtexSetup.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Check-ArtexSetup.ps1)
    - [Help](#start-artexassessmentps1) | [Start-ArtexAssessment.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Start-ArtexAssessment.ps1)
    - [Help](#domains2ipsipv4onlyps1) | [domains2ipsipv4Only.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/domains2ipsipv4Only.ps1)
    - [Help](#disablewindowsdefenderps1) | [DisableWindowsDefender.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/DisableWindowsDefender.ps1)
    - [Help](#kickoffps1) | [kickoff.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/kickoff.ps1)
    - [Help](#invoke-cveriskassessmentps1) | [Invoke-CveRiskAssessment.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Invoke-CveRiskAssessment.ps1)
    - [Help](#easyps1---ease-external-attack-surface-risk-engine) | [easy.ps1 (EASE)](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/easy.ps1)
    - [Help](#invoke-peedeeeffpdftriage-v151ps1) | [Invoke-PeeDeeEffPdfTriage-v1.5.1.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Invoke-PeeDeeEffPdfTriage-v1.5.1.ps1)
    - [Help](#setadaptormetricwired_highestps1) | [SetAdaptorMetricWired_Highest.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/SetAdaptorMetricWired_Highest.ps1)
    - [Help](#crt_enumps1) | [crt_enum.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/crt_enum.ps1)
    - [Help](#set-dynamicnrptdomainblockps1) | [Set-DynamicNrptDomainBlock.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Set-DynamicNrptDomainBlock.ps1)
    - [Help](#wp-cve-validatorps1) | [WP-CVE-Validator.ps1 (WordPress / PHP CVEs)](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/WP-CVE-Validator.ps1)
    - [Help](#ssh-cve-validatorps1) | [SSH-CVE-Validator.ps1 (OpenSSH / Terrapin / regreSSHion)](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/SSH-CVE-Validator.ps1)
    - [Help](#nginx-cve-validatorps1) | [NGINX-CVE-Validator.ps1 (NGINX / HTTP2 / HTTP3)](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/NGINX-CVE-Validator.ps1)
    - [Help](#assetattributionenginepsm1) | [AssetAttributionEngine.psm1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/AssetAttributionEngine.psm1)
    - [Help](#iis-cve-validatorps1) | [IIS-CVE-Validator.ps1 (IIS / NemesIIS / HTTP.sys)](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/IIS-CVE-Validator.ps1)
    - [Help](#verifycfps1) | [VerifyCF.ps1 (Cloudflare Public-Path Verification)](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/VerifyCF.ps1)
    - [Help](#test-webtlspolicyps1) | [Test-WebTlsPolicy.ps1 (TLS and Certificate Assessment)](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Test-WebTlsPolicy.ps1)
    - [Help](#test-githubrepositorysecurityps1) | [Test-GitHubRepositorySecurity.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Test-GitHubRepositorySecurity.ps1)
    - [Help](#invoke-pythonrepositorysecurityscanps1) | [Invoke-PythonRepositorySecurityScan.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Invoke-PythonRepositorySecurityScan.ps1)
  - **[Folder: Azure Active Directory/](#section-azure-active-directory)**
    - [Help](#checktenantpasswordpolicyps1) | [CheckTenantPasswordPolicy.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/CheckTenantPasswordPolicy.ps1)
    - [Help](#get_az_tokenps1) | [get_az_token.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/get_az_token.ps1)
    - [Help](#aadinternals_audit6ps1) | [aadinternals_audit6.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/aadinternals_audit6.ps1)
    - [Help](#get_policiesps1) | [get_policies.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/get_policies.ps1)
    - [Help](#grant_consent_msgraphps1) | [grant_consent_MSGraph.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/grant_consent_MSGraph.ps1)
    - [Help](#sendmailpy) | [sendmail.py](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/sendmail.py)
    - [Help](#check-allpowerfulazureperms3ps1) | [Check-AllPowerfulAzurePerms3.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Check-AllPowerfulAzurePerms3.ps1)
    - [Help](#enum_entra_adminsps1) | [enum_entra_admins.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/enum_entra_admins.ps1)
    - [Help](#find_disabled_accountsps1) | [find_disabled_accounts.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/find_disabled_accounts.ps1)
    - [Help](#watch-azautomationrunbookjobps1) | [Watch-AzAutomationRunbookJob.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Watch-AzAutomationRunbookJob.ps1)
    - [Help](#audit-allusersrolepermsps1) | [Audit-AllUsersRolePerms.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Audit-AllUsersRolePerms.ps1)
    - [Help](#get-disableduserslicensesps1) | [Get-DisabledUsersLicenses.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Get-DisabledUsersLicenses.ps1)
    - [Help](#removem365licensesfromdisabledusersps1) | [RemoveM365LicensesfromDisabledUsers.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/RemoveM365LicensesfromDisabledUsers.ps1)
    - [Help](#inspect-azwebappsecurity-consolidatedps1) | [Inspect-AzWebAppSecurity-Consolidated.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Inspect-AzWebAppSecurity-Consolidated.ps1)
    - [Help](#audit-neversucceedingmailforwardingrulesps1) | [Audit-NeverSucceedingMailForwardingRules.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Audit-NeverSucceedingMailForwardingRules.ps1)
    - [Help](#review-teamslifecyclecleanupcandidatesps1) | [Review-TeamsLifecycleCleanupCandidates.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Review-TeamsLifecycleCleanupCandidates.ps1)
    - [Help](#report-inactiveguestusers-150daysps1) | [Report-InactiveGuestUsers-150Days.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Report-InactiveGuestUsers-150Days.ps1)
    - [Help](#get-azurestorageanonymousaccessps1) | [Get-AzureStorageAnonymousAccess.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Get-AzureStorageAnonymousAccess.ps1)
    - [Help](#test-azureblobanonymousendpointsps1) | [Test-AzureBlobAnonymousEndpoints.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Test-AzureBlobAnonymousEndpoints.ps1)
    - [Help](#test-entratokenprotectionpoliciesps1) | [Test-EntraTokenProtectionPolicies.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Test-EntraTokenProtectionPolicies.ps1)
    - [Help](#get-entraapplicationgovernanceassessmentps1) | [Get-EntraApplicationGovernanceAssessment.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Get-EntraApplicationGovernanceAssessment.ps1)
    - [Help](#bulkmultipermexploitabilityps1) | [BulkMultiPermExploitability.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/BulkMultiPermExploitability.ps1)
    - [Help](#profile-appps1) | [Profile-App.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Profile-App.ps1)
    - [Help](#audit-appdelegationrisksps1) | [Audit-AppDelegationRisks.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/Audit-AppDelegationRisks.ps1)
    - [Help](#new-multitenantoauthconsenttrainingurlps1) | [New-MultiTenantOAuthConsentTrainingUrl.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/New-MultiTenantOAuthConsentTrainingUrl.ps1)
    - [Help](#new-oauthredirectmismatchtrainingurlps1) | [New-OAuthRedirectMismatchTrainingUrl.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/New-OAuthRedirectMismatchTrainingUrl.ps1)
    - [Help](#new-orgonlyoauthconsenttrainingurlps1) | [New-OrgOnlyOAuthConsentTrainingUrl.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/Azure%20Active%20Directory/New-OrgOnlyOAuthConsentTrainingUrl.ps1)
  - **[Folder: On-Prem Active Directory/](#section-on-prem-active-directory)**
    - [Help](#get-adprincipalpermissionsps1) | [Get-AdPrincipalPermissions.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/Get-AdPrincipalPermissions.ps1)
    - [Help](#delegated_rightsps1) | [delegated_rights.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/delegated_rights.ps1)
    - [Help](#servers_get_smbps1) | [servers_get_smb.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/servers_get_smb.ps1)
    - [Help](#gpo_delegation_check2ps1) | [gpo_delegation_check2.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/gpo_delegation_check2.ps1)
    - [Help](#whois_islocal_admin2ps1) | [whois_islocal_admin2.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/whois_islocal_admin2.ps1)
    - [Help](#check_blank_password_usersps1) | [check_blank_password_users.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/check_blank_password_users.ps1)
    - [Help](#check_pssession_blank_passwords2ps1) | [check_PSSession_blank_passwords2.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/check_PSSession_blank_passwords2.ps1)
    - [Help](#check_smb_settings_all_domain_joined_pc_using_ps_remotingps1) | [check_smb_settings_all_domain_joined_pc_using_ps_remoting.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/check_smb_settings_all_domain_joined_pc_using_ps_remoting.ps1)
    - [Help](#check_smb_settings_all_domain_joined_pc_using_wmi_and_remote_registryps1) | [check_smb_settings_all_domain_joined_pc_using_wmi_and_remote_registry.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/check_smb_settings_all_domain_joined_pc_using_wmi_and_remote_registry.ps1)
    - [Help](#inactive_usersps1) | [inactive_users.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/inactive_users.ps1)
    - [Help](#is_ldap_signing_enabledps1) | [is_ldap_signing_enabled.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/is_ldap_signing_enabled.ps1)
    - [Help](#replicate_permissionsps1) | [replicate_permissions.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/replicate_permissions.ps1)
    - [Help](#replicated_rights2ps1) | [replicated_rights2.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/replicated_rights2.ps1)
    - [Help](#setnopreauthps1) | [setNoPreauth.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/setNoPreauth.ps1)
    - [Help](#ad_audit_scriptps1) | [AD_Audit_Script.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/AD_Audit_Script.ps1)
    - [Help](#gpoaclauditps1) | [GpoAclAudit.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/GpoAclAudit.ps1)
    - [Help](#getusersandtheirmanagedbymachinesps1) | [GetUsersAndTheirManagedByMachines.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/GetUsersAndTheirManagedByMachines.ps1)
    - [Help](#test_shares_read_writeps1) | [test_shares_read_write.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/test_shares_read_write.ps1)
    - [Help](#analyze_gpo3ps1) | [analyze_gpo3.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/analyze_gpo3.ps1)
    - [Help](#lan_audit_full2ps1) | [lan_audit_full2.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/lan_audit_full2.ps1)
    - [Help](#checkwritableattributesaduserspyps1) | [CheckWritableAttributesADUsers.py](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/CheckWritableAttributesADUsers.py)
    - [Help](#checkwritableattributesaduserspyps1) | [CheckWritableAttributesADUsers.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/CheckWritableAttributesADUsers.ps1)
    - [Help](#test-addnslowprivwriteps1) | [Test-ADDnsLowPrivWrite.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/On-Prem%20Active%20Directory/Test-ADDnsLowPrivWrite.ps1)


## Usage

Clone the repository:

```powershell
git clone https://github.com/rolling-code/PowerShell-Scripts.git
Set-Location .\PowerShell-Scripts
```

Some legacy scripts use PowerSploit. If a specific script requires it, clone PowerSploit separately:

```powershell
git clone https://github.com/PowerShellMafia/PowerSploit.git
```

Run `kickoff.ps1` from the repository root to install or update common prerequisites. PowerSploit setup requires Windows PowerShell 5.1 and a local PowerSploit clone.

```powershell
.\kickoff.ps1
```

Navigate to the relevant directory and run the desired script. For example:

```powershell
Set-Location '.\Azure Active Directory'
.\get_az_token.ps1
```

Review each script's comment-based help, parameters, prerequisites, and safety notes before execution. Use authorized test accounts and environments where a script performs active validation or makes changes.

## Notes

- Scripts are organized by domain (e.g., Azure AD, On-Prem AD).
- Contributions and suggestions are welcome!

## --  Section: Azure Active Directory --
---
#### CheckTenantPasswordPolicy.ps1

Performs a read-only Microsoft Entra Smart Lockout configuration check using an existing Azure CLI authentication session and Microsoft Graph.

- Identifies whether custom Password Rule Settings exist.
- Displays configured lockout values when available.
- Reports Microsoft's documented defaults when no custom settings are detected.
- Does not modify tenant settings or perform failed-password attempts.

**Usage:**

```powershell
Set-Location '.\Azure Active Directory'
.\CheckTenantPasswordPolicy.ps1
```

**Interpretation:** Microsoft's public-cloud defaults are 10 failed attempts and an initial 60-second lockout. When no custom policy is returned, these defaults are expected, but runtime enforcement is not independently verified.

---
### `Check-AllPowerfulAzurePerms3.ps1`
A series of insightful articles on cloud permissions was recently published by Sonrai Security:
https://sonraisecurity.com/blog/powerful-cloud-permissions-you-should-know-part-1/

I gathered all the Azure permissions they highlighted and wrote a PowerShell script to validate them in my environment. Automating these checks enables the operations team (validates the current user's permissions) to:
- Validate issues consistently
- Reproduce findings on demand
- Schedule regular cybersecurity health assessments

---
### `get_az_token.ps1`

ROPC Authentication Control Validation
This controlled test evaluates whether a specifically authorized Microsoft Entra public-client application can obtain a token for a designated test account through the Resource Owner Password Credentials flow. Because ROPC cannot perform interactive authentication or satisfy an MFA challenge, a response such as AADSTS50076 confirms that the applicable sign-in requires MFA and blocks the legacy password-only flow.
A successful token response indicates that the tested user, client application, resource and sign-in context were permitted to authenticate using username and password without completing MFA at the time of the test. It does not prove that Conditional Access is absent globally or that all users and applications have the same behavior. Microsoft has deprecated ROPC because it requires direct handling of user passwords and is incompatible with MFA, passwordless authentication and modern interactive controls.

**Sign-in error** code `50076` in Azure AD **indicates that MFA (Multi-Factor Authentication) is required**.

Notice the PowerShell user agent given we are using API calls from PS
![Notice the PowerShell user agent](Azure%20Active%20Directory/docs/image-20250514-202526.png)

Notice the MFA requirement error description, as expected.
![Notice the MFA requirement](Azure%20Active%20Directory/docs/image-20250514-202748.png)

```powershell
.\get_az_token.ps1 -TenantId "xxx" -Username "you@foo.bar" -ClientId "yyy" -AcknowledgeAuthorizedTesting
```

---
### `aadinternals_audit6.ps1`

Uses AADinternals to run Eight security checks on the tenant.

1) Global Admins (<= 5)
2) Conditional Access - MFA for All Users
3) Security Defaults Disabled
4) MFA Status
5) Access Package Catalogs Present
6) Service Principals Without Roles
7) Tenant Settings - DirSync & SSPR
8) Block Legacy Authentication

---
<a id="get_policiesps1"></a>

### `get_policies.ps1` (Must be granted access to MS Graph!)

Performs a read-only analysis of the user-assignment scope for Microsoft Entra Conditional Access policies. The script resolves direct and transitive group memberships, active supported directory roles, policy inclusions and exclusions, and policy state, then explains why each policy targets, excludes, or does not target the specified user.
The script does not calculate whether every policy will trigger during a specific authentication attempt. Conditional Access runtime conditions such as cloud application, device compliance, platform, location, user or sign-in risk, client type, and authentication flow require the Conditional Access What If tool or sign-in-log evidence.

```powershell
.\get_policies.ps1 -UserPrincipalName "foo@contoso.com" -OutputCsv ".\ConditionalAccessUserTargeting.csv"
```

Microsoft Graph Command Line Tools must be granted. If not you will be prompted like so:

<img src="Azure%20Active%20Directory/docs/Screenshot%202025-07-30%20135129.png" alt="Not enough permissions" width="300" height="500"/>

---
<a id="grant_consent_msgraphps1"></a>

### `grant_consent_MSGraph.ps1` (Must be granted access to MS Graph!)

Demonstrates how a privileged Microsoft Graph administrator can programmatically create a user-specific delegated permission grant between a client service principal and Microsoft Graph, then assign the client application to the selected user. The delegated grant authorizes the application to call Microsoft Graph on behalf of that user, subject to the granted scopes and the user's own effective permissions.
This administrative workflow illustrates one mechanism that can be abused after a highly privileged identity or application is compromised. The script does not create a malicious application, perform consent phishing, obtain tokens, or independently bypass MFA. Because it modifies tenant consent and application assignments using highly privileged Graph permissions, it should be used only in an isolated lab or explicitly authorized administrative workflow.

```powershell
.\grant_consent_MSGraph.ps1  -ClientAppId "11111111-1111-1111-1111-111111111111"

.\grant_consent_MSGraph.ps1 -UserPrincipalName "alice@contoso.com"
```


---
### `sendmail.py`

Sends an authorized email through Microsoft Graph using app-only client-credentials authentication and the Mail.Send application permission. The script accepts configurable sender, recipient, subject, and message-body values, reads the application secret from an environment variable, supports a dry-run mode, and returns detailed Microsoft Graph errors without printing or storing access tokens.
The Entra application must have the Microsoft Graph Mail.Send application permission with administrator consent. Because this permission can provide broad mail-sending capability, Exchange Online App RBAC should be used to restrict the application to approved sender mailboxes. An HTTP 202 Accepted response confirms that Microsoft Graph accepted the message for processing, but does not guarantee final delivery.

```powershell
$secureSecret = Read-Host "Enter the application client secret" -AsSecureString

$env:ENTRA_CLIENT_SECRET = [System.Net.NetworkCredential]::new(
    "",
    $secureSecret
).Password

python .\sendmail.py 
    --tenant-id "00000000-0000-0000-0000-000000000000" 
    --client-id "11111111-1111-1111-1111-111111111111" 
    --sender "notifications@contoso.com" 
    --recipient "analyst@contoso.com" 
    --subject "Microsoft Graph mail validation" 
    --body "This is an authorized app-only Microsoft Graph email test." 
    --acknowledge-authorized-mailbox 
    --dry-run
```
Send the message by removing --dry-run

---
### `Get-AzureStorageAnonymousAccess.ps1`

This read-only script audits Azure Storage accounts across all subscriptions accessible to the signed-in user. It uses Azure Resource Manager to inspect account settings and container ACLs, classifies effective anonymous access, and exports account-level and container-level CSV reports without requesting storage keys, generating SAS tokens, or changing resources.

---
### `Test-AzureBlobAnonymousEndpoints.ps1`

This script consumes the container CSV generated by Get-AzureStorageAnonymousAccess.ps1 and performs unauthenticated curl.exe tests against each applicable Blob container. It checks anonymous container enumeration and can optionally validate exact-object access using a one-byte range request when the CSV contains an ExactBlobName column.

```powershell
.\Test-AzureBlobAnonymousEndpoints.ps1 -InputCsv "C:\Users\mario\StorageContainerPublicAccessDetails-20260730-003512.csv"
```


---
<a id="enum_entra_adminsps1"></a>

### `enum_entra_admins.ps1 `

Searches Microsoft Entra for groups whose display names match a configurable administrator-like pattern and exports their direct and nested user members to AdminLikeAccounts_Report.csv. The report includes each user's current Entra account status and hybrid synchronization attributes, but the naming match is a discovery signal and does not by itself prove that a group grants privileged access.
By default, the script searches for group names containing administrator and resolves membership transitively, including users inherited through nested groups.

---
### `find_disabled_accounts.ps1`

Reads any CSV containing Microsoft Entra user principal names or object IDs and checks whether each unique account is enabled or disabled in Entra ID. The script automatically detects common identity-column names, exports disabled accounts to DisabledAccounts_Report.csv, and can optionally produce a complete report containing enabled, disabled, unresolved, and failed lookups.
The script queries Microsoft Graph and therefore does not require a corporate network, VPN, domain controller, RSAT, or the on-premises Active Directory PowerShell module

```powershell
.\find_disabled_accounts.ps1 -CsvPath ".\accounts.csv"
```


---
### `Get-DisabledUsersLicenses.ps1`

Scans Microsoft Entra ID for disabled users who still have assigned Microsoft licenses and resolves license SKU identifiers into readable product names. The script exports one row per user-license assignment, distinguishes direct licensing from group-based licensing, identifies the assigning group, and records assignment state and errors.
An optional per-user summary consolidates each disabled account's licenses and assignment methods for easier license-reclamation review. The script is completely read-only and does not modify users, groups, or license assignments.

```powershell
.\Get-DisabledUsersLicenses6.ps1 
    -ExportCsv ".\DisabledUserLicenseDetails.csv" 
    -SummaryCsv ".\DisabledUserLicenseSummary.csv"
```

---
### `RemoveM365LicensesfromDisabledUsers.ps1`

Audits disabled Microsoft Entra users with effective license assignments and exports detailed license-source and action-summary reports. The script distinguishes directly assigned licenses from group-based licensing and operates in audit-only mode by default. Direct licenses can be removed only through the explicit -Execute switch, with support for approved-user CSV input, targeted UPNs, -WhatIf, confirmation prompts, and detailed action logging. Reuses the current Microsoft Graph PowerShell session and does not request new consent automatically.

Audit Mode
```powershell
# Reuse an existing Microsoft Graph session.
Connect-MgGraph -Scopes "User.Read.All", "Organization.Read.All" -NoWelcome

# Audit all disabled licensed member accounts.
# No licenses are removed.
.\RemoveM365LicensesfromDisabledUsers.ps1
```

Removal Mode
```powershell
# Reuse an existing Microsoft Graph session with license-management permission.
Connect-MgGraph -Scopes "User.Read.All", "Organization.Read.All", "LicenseAssignment.ReadWrite.All" -NoWelcome

# Preview the removal of directly assigned licenses from users
# listed in a reviewed CSV. No licenses are removed with -WhatIf.
.\RemoveM365LicensesfromDisabledUsers.ps1 `
    -ApprovedUsersCsv ".\approved-users.csv" `
    -Execute `
    -WhatIf

# After reviewing the preview, remove -WhatIf to execute.
.\RemoveM365LicensesfromDisabledUsers.ps1 `
    -ApprovedUsersCsv ".\approved-users.csv" `
    -Execute
```



---
** Azure AD application auditing tools **

### `Get-EntraApplicationGovernanceAssessment.ps1`

Performs a read-only, evidence-driven Microsoft Entra application-governance assessment and exports a structured multi-sheet Excel workbook plus matching JSON evidence. The script centralizes application registrations, enterprise application service principals, ownership, owner account status, direct active Entra roles, application and delegated permissions, enterprise assignments, password and certificate metadata, App Instance Property Lock, publisher verification, multitenant posture, user-assignment requirements, workload sign-in activity where available, and conservative governance classifications.

The assessment reuses an existing Azure CLI Microsoft Graph token by default, displays the signed-in identity, tenant, OAuth client, granted authorization, current stage, pagination, and completion percentage, and performs only read operations. Alternative existing-Graph and interactive authentication modes are available where those clients already have suitable consent.

The generated workbook includes complete inventories for all collected application registrations and service principals, a normalized combined inventory, explicit inventory-parity checks, and separate worksheets for governance evidence and review leads. Classifications are intended for prioritization and follow-up validation; they do not treat every ownerless, old, multitenant, or credential-bearing application as a confirmed vulnerability.

Key worksheets include:
- **Application Inventory**: every collected application registration.
- **Service Principal Inventory**: every collected enterprise application service principal, including tenant-owned applications, external or multitenant applications, Microsoft-published applications, managed identities, legacy service principals, and other objects.
- **Combined Inventory**: normalized application-registration and service-principal inventory.
- **Owners** and **Owner Active Roles**: ownership and direct active Entra-role context.
- **All App Permissions** and **Graph App Permissions**: app-only permissions across resource APIs and the Microsoft Graph subset.
- **Delegated Grants** and **Enterprise Assignments**: delegated consent scopes and assigned users, groups, or service principals.
- **Credentials**, **Ownerless Apps**, **Old Applications**, and **Disabled With Grants**: governance review leads.
- **App Instance Lock**, **Publisher Verification**, **Multitenant Apps**, **Sign-In Activity**, **Classifications**, and **Errors**: hardening context, activity coverage, prioritized relationships, and collection limitations.

Requires PowerShell 7.2 or later, Microsoft.Graph.Authentication, ImportExcel, Azure CLI for the default authentication mode, and an already-authorized Microsoft Graph token with sufficient access. The script does not request new tenant consent automatically and does not modify applications, service principals, owners, credentials, permissions, grants, assignments, roles, or policies.

```powershell
Set-Location '.\Azure Active Directory'

.\Get-EntraApplicationGovernanceAssessment.ps1 `
    -AuthenticationMode AzureCLI `
    -TenantId '00000000-0000-0000-0000-000000000000'
```

Use a non-default age threshold for the **Old Applications** worksheet:

```powershell
.\Get-EntraApplicationGovernanceAssessment.ps1 `
    -AuthenticationMode AzureCLI `
    -TenantId '00000000-0000-0000-0000-000000000000' `
    -OldAppAgeDays 730
```

### `BulkMultiPermExploitability.ps1`
BulkMultiPermExploitability.ps1 reviews Microsoft Entra applications for granted Microsoft Graph permissions that match a configurable high-risk permission catalog.
The script evaluates both:

Application permissions, represented by app-role assignments
Delegated permissions, represented by OAuth2 permission grants

It accepts an application inventory CSV containing an ApplicationClientId column. Export the **Application Inventory** worksheet generated by Get-EntraApplicationGovernanceAssessment.ps1 to CSV when a focused revalidation workflow is needed.
The script is read-only. It reuses the current Microsoft Graph PowerShell session, does not request consent, does not modify application permissions, and does not disconnect the existing session.

The recommended input is generated by: Get-EntraApplicationGovernanceAssessment.ps1
The recommended input for this permission review is: entra-application-registrations-YYYYMMDD-HHMMSS.csv
```powershell
.\BulkMultiPermExploitability.ps1 
    -InputCsvPath ".\entra-application-registrations-20260730-175924.csv"
```


### `Profile-App.ps1`
- **Purpose:** Profiles a single AppId in detail.  
Creates a governance-ready profile for a single Microsoft Entra application using its application client ID.
Output includes:
Application registration and service principal metadata, owners, password and certificate credential metadata, application permissions, delegated OAuth consent grants, enterprise application assignments, interactive sign-ins, service principal sign-ins, and data-availability warnings.
Run ad hoc when investigating findings from BulkMultiPermExploitability.ps1, reviewing a privileged integration, validating an application owner, or assessing an application before remediation.
```powershell
.\Profile-App.ps1 -TargetAppId "xxx"
```

### `Audit-AppDelegationRisks.ps1`
Audits delegated OAuth consent grants for a single Microsoft Entra application, expands each granted scope into an individual record, and identifies high-impact delegated permissions using a built-in or caller-supplied risk catalog.

Identifies tenant-wide AllPrincipals consent, privileged delegated scopes, missing ownership, and principals assigned to access an enterprise application. Intended for evidence-driven application reviews, consent investigations, and least-privilege validation.

Run ad hoc when investigating suspicious applications, validating findings from BulkMultiPermExploitability.ps1, or reviewing privileged third-party integrations.

```powershell
.\Get-EntraApplicationGovernanceAssessment.ps1 -AuthenticationMode AzureCLI -TenantId "00000000-0000-0000-0000-000000000000"

.\BulkMultiPermExploitability.ps1 -ScopeCsvPath ScopeBreakdown.csv //This parses previously generated CSV file
```

```powershell
.\Profile-App.ps1 -TargetAppId dddddd-ba25-43c7-a710-cxxxx

.\Audit-AppDelegationRisks.ps1 -TargetAppId dddddd-ba25-43c7-a710-cxxxx
```

### `Audit-AllUsersRolePerms.ps1`

Performs a tenant-wide, read-only audit of Microsoft Entra default user permissions, active directory-role assignments, and high-privilege Azure RBAC access. Expands role-assignable and Azure RBAC groups into effective user privilege paths, distinguishes direct from group-derived assignments, and generates timestamped findings, evidence, coverage, warning, and governance reports.

```powershell
.\Audit-AllUsersRolePerms.ps1
```

---
 **OAuth consent and application trust awareness demonstrations**

These scripts generate controlled Microsoft Entra OAuth authorization URLs for authorized security-awareness training and application-trust validation.

Together, they demonstrate three distinct scenarios:

- An organization-only application registered in the user's tenant
- An intentionally invalid redirect URI rejected by Microsoft Entra
- A multi-tenant application that can present a consent request across organizational boundaries

The scripts construct authorization URLs only. They do not create or modify application registrations, deliver links, open browsers, exchange authorization codes, acquire tokens, or access user data.

Application Registration and Redirect URI Requirements

The GitHub Pages examples can be opened immediately to preview the user-facing simulation pages. However, previewing a page is not the same as completing its OAuth flow.

For the OAuth flows that reach GitHub Pages, a real application registration and an exact registered redirect URI are mandatory. The application and the GitHub Pages URL are therefore intertwined:

The application must be registered in the simulation administrator's own tenant.
OAuth parameters such as the client ID must come from that application registration.
The corresponding GitHub Pages callback URL must be entered as an authorized redirect URI on that same application.
The redirect URI supplied during authorization must exactly match the registered value.
Reusing another organization's client ID or copying only the example URL will not produce a functional OAuth flow.


## Application Registration, Redirect URI, and Page Relationship

For the OAuth flows that reach GitHub Pages, a real application registration and an exact registered redirect URI are mandatory. The application registration, client ID, tenant, authorization URL, and GitHub Pages callback URL must be configured as one matching set.

| Component | Required configuration | Relationship to the application and URL | Preview or validation |
|---|---|---|---|
| Application registration | Create an application **registered in the user's own tenant**, meaning a tenant where the authorized tester or simulation administrator can create and configure applications. | The application provides the client ID used by the OAuth authorization request. Copying the generic examples does not create or register this application automatically. | Confirm that the application appears under **Microsoft Entra ID > App registrations** in the tenant used for the authorized simulation. |
| Tenant context | Use a tenant controlled by the authorized tester or simulation administrator. The application must be **registered in one tenant** before its client ID can be used in the OAuth flow. | The tenant determines where the application exists, which identity provider processes the request, and which application configuration is evaluated. | Confirm that the tenant used in the authorization URL is the tenant where the application was registered. |
| Client ID | Replace the generic client ID placeholder with the Application (client) ID generated for the newly registered application. | The client ID identifies the application whose redirect URI configuration Microsoft Entra ID will validate. A client ID copied from an example or another organization is not interchangeable with an application registered in the operator's tenant. | Compare the client ID in the generated authorization URL with the Application (client) ID shown in the application's Overview page. |
| Registered redirect URI | Add `https://rolling-code.github.io/PowerShell-Scripts/oauth-training-success.html` as a redirect URI on the same application identified by the client ID. | The redirect URI supplied in the OAuth request must exactly match the URI registered on that application. The application and URL are therefore directly intertwined. | Confirm that the complete URL, including `https://`, capitalization, path, filename, and `.html` extension, exactly matches the redirect URI configured on the application. |
| GitHub Pages callback page | The simulation uses `https://rolling-code.github.io/PowerShell-Scripts/oauth-training-success.html` as its GitHub Pages destination. | This page is the destination reached after the identity provider processes the request. Publishing or opening the page does not automatically create the required application registration. | **[OPEN THIS URL](https://rolling-code.github.io/PowerShell-Scripts/oauth-training-success.html)** to preview what the page will look like once the application is created and correctly configured. |
| OAuth authorization URL | The applicable PowerShell script constructs the authorization URL by combining the tenant context, client ID, requested permissions, and registered GitHub Pages redirect URI. | All values must belong to the same authorized simulation. Changing the client ID, tenant, or callback URL without updating the corresponding application registration breaks the relationship. | Inspect the generated authorization URL and verify that its client ID and redirect URI match the application registration. |
| Direct page preview | The GitHub Pages URL may be opened directly before creating the application. | Direct access is a **visual preview only**. It shows what the destination page will look like, but it does not validate the application, create an OAuth request, grant permissions, or complete an OAuth flow. | **[OPEN THIS URL TO PREVIEW THE PAGE](https://rolling-code.github.io/PowerShell-Scripts/oauth-training-success.html)** |
| Complete authorized simulation | Combine an application **registered in the user's own tenant**, its actual client ID, the correct tenant context, and the exact registered GitHub Pages redirect URI. | This is not a simple copy-and-paste operation. The application and callback URL must be intentionally configured together by the authorized tester or simulation administrator. | Complete the simulation only after confirming that the client ID, tenant, redirect URI, GitHub Pages URL, and relevant script parameters all refer to the same configured application. |

### `New-MultiTenantOAuthConsentTrainingUrl.ps1`

Generates a constrained Microsoft identity platform authorization URL for an operator-owned, multi-tenant Microsoft Entra application.
 
The scenario demonstrates how an application registered in one tenant can present a Microsoft-hosted sign-in and consent request to users in another organization. It emphasizes the importance of validating the application publisher, tenant context, requested permissions, and expected business purpose.
 
The application and redirect URI must already be configured by the authorized operator. The script does not create or modify application registrations, deliver the URL, open a browser, exchange authorization codes, acquire tokens, or access user data.

```powershell
.\New-MultiTenantOAuthConsentTrainingUrl.ps1 `
    -ClientId "11111111-1111-1111-1111-111111111111" `
    -Authority "organizations" `
    -RedirectUri "https://rolling-code.github.io/PowerShell-Scripts/oauth-training-multitenant.html" `
    -CopyToClipboard `
    -AcknowledgeAuthorizedTraining
```

---
### `New-OAuthRedirectMismatchTrainingUrl.ps1`

Generates an OAuth authorization URL containing an intentionally unregistered redirect URI to demonstrate Microsoft Entra redirect URI validation. 

The expected result is an `AADSTS50011` error from Microsoft Entra. This teaches that a familiar application name or genuine Microsoft-hosted sign-in page cannot override the redirect URIs registered on an application. 

The demonstration requires an application registration owned by the operator or explicitly authorized for testing. It does not use a Microsoft-owned client ID, modify the application, acquire tokens, or redirect to a custom training page.

```powershell
.\New-OAuthRedirectMismatchTrainingUrl.ps1 `
    -TenantId "00000000-0000-0000-0000-000000000000" `
    -ClientId "11111111-1111-1111-1111-111111111111" `
    -IntentionallyUnregisteredRedirectUri "https://example.invalid/not-registered" `
    -CopyToClipboard `
    -AcknowledgeAuthorizedTraining
```

---
<a id="get-appsecurityweeklydigest-v103ps1"></a>


#### Watch-AzAutomationRunbookJob.ps1

Monitors an existing Azure Automation runbook job, periodically reports its current state, and displays newly available Output, Verbose, Warning, Error, or Progress stream records until the job reaches a terminal state.

The script can monitor a supplied job ID or automatically select the most recent job for a specified runbook. It reuses the current Azure PowerShell context by default and does not start, stop, suspend, or modify Azure Automation jobs.

Monitor the latest runbook job
```powershell
.\Watch-AzAutomationRunbookJob.ps1 `
    -ResourceGroupName "rg-automation" `
    -AutomationAccountName "aa-security-operations" `
    -RunbookName "Invoke-SecurityValidation"
```
Monitor a specific job and all streams
```powershell
.\Watch-AzAutomationRunbookJob.ps1 `
    -ResourceGroupName "rg-automation" `
    -AutomationAccountName "aa-security-operations" `
    -RunbookName "Invoke-SecurityValidation" `
    -JobId "00000000-0000-0000-0000-000000000000" `
    -Streams Any `
    -PollSeconds 10
```
Permit interactive authentication when required
```powershell
.\Watch-AzAutomationRunbookJob.ps1 `
    -ResourceGroupName "rg-automation" `
    -AutomationAccountName "aa-security-operations" `
    -RunbookName "Invoke-SecurityValidation" `
    -AllowInteractiveLogin
```

---
### `Inspect-AzWebAppSecurity-Consolidated.ps1`
Will check Web app for things like:
- Outbound IPs
- Hostnames
- Publishing Profiles
- TLS
- Secrets
- Key Vault
- Defender
- WAF etc...

```powershell
.\Inspect-AzWebAppSecurity-Consolidated.ps1 -SubscriptionId xxx -ResourceGroup "yyy" -AppName "zzz"
```

---
### `Audit-NeverSucceedingMailForwardingRules.ps1`

Audits Exchange Online mailbox forwarding and Inbox rules for deterministic "will not succeed" or cleanup-worthy conditions.

This script checks user and shared mailboxes for Exchange Online mailbox-level forwarding and Inbox rules that are stale, disabled, expired, or reference recipients that no longer resolve. It is intended to produce CSV evidence for mailbox rule cleanup, Secure Score remediation, and Exchange hygiene user stories.

It checks for things like:

- Mailbox-level forwarding to unresolved recipients
- Inbox rules that forward, redirect, or forward as attachment to unresolved recipients
- Rules pointing to soft-deleted, legacyDN, GUID, or missing Exchange recipients
- Expired Inbox rule date conditions that should no longer match future mail
- Disabled Inbox rules, when `-IncludeDisabledRules` is used
- External forwarding that would be blocked by the tenant outbound forwarding policy, when `-IncludePolicyBlockedExternalForwarding` is used
- Inbox rule warning messages, when `-IncludeReviewWarnings` is used

Useful for identifying stale mailbox rules, broken forwarding logic, and forwarding-related exfiltration risk. Microsoft documents that Inbox rules can forward or redirect mailbox messages, and Microsoft also warns that automatic forwarding can be abused after account compromise for data disclosure/exfiltration.

```powershell
.\Audit-NeverSucceedingMailForwardingRules.ps1 -OutputDirectory . -IncludeReviewWarnings
```

---
### `Review-TeamsLifecycleCleanupCandidates.ps1`

Performs a read-only Microsoft Teams lifecycle hygiene review.

Will check Teams-backed Microsoft 365 groups for things like:

- Teams with no members
- Teams with no enabled/active members
- Teams with disabled members present
- Teams with external/guest members
- Teams with no owners
- Teams with no enabled/active owners
- Teams with excessive owners based on a configurable threshold

This script is useful for identifying stale, orphaned, or risky Teams that may need owner validation, membership cleanup, archiving, or deletion review.

The script does **not** delete, archive, or modify any Teams.

```powershell
.\Review-TeamsLifecycleCleanupCandidates.ps1
```

---
### `Report-InactiveGuestUsers-150Days.ps1`

Creates a read-only report of Microsoft Entra guest users who have been inactive for more than a defined number of days.

By default, the script reports guest users inactive for more than **150 days** and exports the results to CSV, sorted from oldest sign-in to newest sign-in.

Will check Microsoft Entra guest users for things like:

- Guest account display name
- Guest user principal name
- Mail address
- Account enabled/disabled state
- External user state
- Created date
- Last successful sign-in date
- Last interactive sign-in date
- Last non-interactive sign-in date
- Effective last sign-in date
- Days since last sign-in
- Inactivity reason
- Recommended action
- Object ID

Guests with no sign-in date are included as **Never signed in** if the guest account was created before the inactivity threshold.

This script is useful for reviewing stale B2B/guest accounts before disabling or removing access.

The script does **not** block, delete, or modify users.

```powershell
.\Report-InactiveGuestUsers-150Days.ps1
```

---
### `Test-EntraTokenProtectionPolicies.ps1`

Read-only PowerShell audit script that retrieves Microsoft Entra Conditional Access policies through an existing Azure CLI session and evaluates whether Token Protection is configured.

The script identifies:

Native Token Protection for supported Windows applications accessing Exchange Online, SharePoint Online, Microsoft Teams, Azure Virtual Desktop, or Windows 365.
Browser-based Token Protection Preview for supported web applications accessing Azure Resource Manager.
Policies with enabled but incomplete or nonstandard Token Protection targeting.
Conditional Access policies without Token Protection.

```powershell
.\Test-EntraTokenProtectionPolicies.ps1
```

---
### `New-OrgOnlyOAuthConsentTrainingUrl.ps1`

Generates a constrained, tenant-specific Microsoft identity platform authorization URL for an organization-only OAuth consent-awareness demonstration. 

The scenario shows how an application registered in the user's own Microsoft Entra tenant can present a genuine Microsoft consent screen. It teaches participants to validate the application publisher, requested permissions, and expected business purpose rather than trusting the sign-in page or application name alone. 

The application and redirect URI must already be configured by the authorized operator. The script does not create or modify the application registration, deliver the URL, open a browser, exchange authorization codes, acquire tokens, or access user data.

```powershell
.\New-OrgOnlyOAuthConsentTrainingUrl.ps1 `
    -TenantId "00000000-0000-0000-0000-000000000000" `
    -ClientId "11111111-1111-1111-1111-111111111111" `
    -RedirectUri "https://rolling-code.github.io/PowerShell-Scripts/oauth-training-success.html" `
    -CopyToClipboard `
    -AcknowledgeAuthorizedTraining
```




## --  Section: On-Prem Active Directory --
---
### `Get-AdPrincipalPermissions.ps1`

Audits Active Directory ACEs that apply to a user through direct and nested security-group membership beneath a specified LDAP search base. Reports effective principals, rights, inheritance, scoped object types, and risk context, with optional CSV export for further review.

```powershell
.\Get-AdPrincipalPermissions.ps1 -Username "XXX\analyst" -Domain "DC=YYYYYY,DC=net"
```

## Understanding the output

Each output row represents one matching Access Control Entry associated with the target user or one of the user's direct or nested security groups.

### Key fields

- **ObjectDN:** Distinguished name of the AD object whose security descriptor contains the ACE.
- **ObjectClass:** Type of AD object, such as a user, group, organizational unit, computer, or Group Policy container.
- **Principal:** Target user or group to which the ACE applies.
- **PrincipalType:** Whether the matching principal is the user or an AD security group.
- **Rights:** Active Directory rights recorded in the ACE.
- **AccessControlType:** Indicates whether the ACE allows or denies the listed rights.
- **IsInherited:** Indicates whether the ACE is explicit on the object or inherited from a parent.
- **ObjectType:** Attribute, object class, property set, or extended right scoped by the ACE.
- **RiskSeverity / RiskReason:** Triage guidance generated by the script. These fields assist review but do not replace validation of the affected object and scoped right.

## Rights that warrant closer review

Prioritize ACEs containing:

- **GenericAll:** Full control over the affected AD object.
- **GenericWrite:** Broad ability to modify writable properties.
- **WriteDacl:** Ability to change the object's permissions and potentially grant additional access.
- **WriteOwner:** Ability to assume ownership and potentially alter permissions.
- **WriteProperty:** Ability to modify one or more attributes. Impact depends on the attribute or property set shown in `ObjectType`.
- **ExtendedRight:** A scoped control right whose impact depends on `ObjectType`. Some extended rights are sensitive, while others, such as **Apply Group Policy**, are expected and low risk.
- **CreateChild / DeleteChild:** Ability to create or remove specific child-object types beneath a container or OU.
- **Delete / DeleteTree:** Ability to delete an object or an object subtree.

Always evaluate:

1. The affected object in `ObjectDN`
2. Whether the ACE is explicit or inherited
3. The granting principal
4. The scoped attribute, class, or extended right in `ObjectType`
5. Whether the permission is required for the principal's documented function

---
### `delegated_rights.ps1`

Performs a read-only, evidence-oriented audit of Active Directory access control entries that apply to one security principal beneath a specified LDAP search base. The script resolves the supplied user, group, computer, managed service account, or SID; compares ACE trustees by SID instead of display-name text; and can expand recursive AD group membership with the LDAP matching-in-chain rule.

The collector uses `System.DirectoryServices.DirectorySearcher` with `SecurityMasks=Dacl`, which avoids serialized `nTSecurityDescriptor` objects that may not expose usable access rules in PowerShell 7. It resolves schema GUIDs and control-access GUIDs into readable names, identifies GPO GUIDs and display names, and distinguishes direct rights from rights obtained through recursive group membership.

##### What the script does
- Requires PowerShell 7 and the ActiveDirectory module.
- Validates the LDAP search base and resolves the target principal to a SID.
- Optionally includes recursive AD security-group membership with `-IncludeAuthorizationGroups`.
- Enumerates DACLs beneath the selected domain or container using paged LDAP.
- Reports the affected object name, class, distinguished name, trustee, SID, allow or deny state, AD rights, inheritance, object type, and inherited object type.
- Resolves attribute, class, property-set, and control-access GUIDs from the AD schema and Extended-Rights container.
- Resolves Group Policy container GUIDs into readable GPO display names.
- Separates direct ACEs from group-derived ACEs through `AppliesThrough`.
- Preserves all matching explicit and inherited ACEs in the detailed evidence CSV.
- Produces an explicit-only summary CSV to suppress inherited duplicates during review.
- Produces a separate coverage CSV for objects whose DACL was not returned or could not be parsed.
- Displays progress during large directory scans and returns structured summary objects to the pipeline.

##### Usage

Audit direct ACEs assigned to a principal across a domain:

```powershell
Set-Location '.\On-Prem Active Directory'

.\delegated_rights.ps1 `
    -Username 'CONTOSO\analyst' `
    -Domain 'DC=contoso,DC=com'
```

Include rights inherited through recursive AD group membership and export evidence:

```powershell
.\delegated_rights.ps1 `
    -Username 'CONTOSO\analyst' `
    -Domain 'DC=contoso,DC=com' `
    -IncludeAuthorizationGroups `
    -OutputPath '.\delegated_rights-results.csv'
```

Use a specific directory server:

```powershell
.\delegated_rights.ps1 `
    -Username 'CONTOSO\analyst' `
    -Domain 'DC=contoso,DC=com' `
    -Server 'dc01.contoso.com' `
    -IncludeAuthorizationGroups `
    -OutputPath '.\delegated_rights-results.csv'
```

##### Output

When `-OutputPath '.\delegated_rights-results.csv'` is supplied, the script writes:
- `delegated_rights-results.csv`: all matching explicit and inherited ACEs.
- `delegated_rights-results-summary.csv`: explicit ACEs only, suitable for concise delegation review.
- `delegated_rights-results-coverage.csv`: objects reported as `NoDaclReturned` or `DaclParseError`.

Key fields include:
- `ObjectDN` and `ObjectClass`: the AD object whose security descriptor contains the ACE.
- `MatchedPrincipal`: the user or recursive group whose SID matched the ACE.
- `AppliesThrough`: `Direct` or `AuthorizationGroup`.
- `ActiveDirectoryRights`: rights such as `GenericAll`, `WriteProperty`, `ExtendedRight`, or `ReadProperty`.
- `ObjectTypeName` and `InheritedObjectTypeName`: readable schema or control-access names.
- `GpoGuid` and `GpoDisplayName`: populated when the affected object belongs to a GPO.
- `IsInherited`: whether the ACE was inherited from a parent object.

##### Interpretation and limitations
- A matching ACE establishes that the listed SID is present in the object's DACL; impact still depends on the affected object, allow or deny state, inheritance, scoped GUID, and business purpose.
- `Apply Group Policy` plus read or execute rights is normally GPO filtering evidence, not GPO modification authority.
- Prioritize `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, sensitive `WriteProperty`, and high-impact `ExtendedRight` entries for review.
- `NoDaclReturned` means the object was not evaluated by this collection method. It does not mean delegated rights are absent.
- Results obtained through recursive group membership represent AD group-derived delegation paths; they do not reconstruct every dynamic SID that may appear in a complete Windows access token.
- Generated CSV files can contain internal distinguished names, SIDs, group names, and GPO names and should not be committed to a public repository.

---
### `servers_get_smb.ps1`

Performs a read-only inventory of SMB shares across enabled Windows Server computer accounts discovered in Active Directory. The script uses direct LDAP for server discovery, then tries two independent collection methods so that WinRM is not a single point of failure.

The preferred method uses PowerShell remoting and `Get-SmbShare` plus `Get-SmbShareAccess` to collect detailed share configuration and share-level ACEs. If WinRM is unavailable or the current account is not authorized for remoting, the script tests TCP/445 and falls back to the native Windows `NetShareEnum` API to inventory share names, types, special-share status, and comments.

##### What the script does
- Requires PowerShell 7 and the ActiveDirectory module.
- Discovers enabled computer accounts whose operating system identifies them as Windows Server.
- Uses paged LDAP through `System.DirectoryServices.DirectorySearcher`, avoiding ADWS enumeration-context failures during large inventories.
- Can use an operator-supplied LDAP server or automatically discover a usable directory endpoint.
- Tests WinRM on TCP/5985 by default or TCP/5986 with `-UseSsl`.
- Uses one remote operation per WinRM-accessible server to collect shares and share-level permissions.
- Falls back to TCP/445 and `NetShareEnum` when WinRM fails.
- Excludes special or administrative shares by default and supports `-IncludeSpecialShares` when required.
- Supports alternate credentials for the WinRM collection path through `-Credential`.
- Processes servers in parallel with a configurable `-ThrottleLimit`.
- Records every server's collection outcome and complete error evidence in a coverage CSV.
- Produces an inventory row for each share ACE collected through WinRM or one inventory row per share discovered through the SMB-native fallback.

##### Usage

Run with automatic LDAP endpoint discovery and default output paths:

```powershell
Set-Location '.\On-Prem Active Directory'

.\servers_get_smb.ps1
```

Use a specific LDAP directory server:

```powershell
.\servers_get_smb.ps1 `
    -Server 'dc01.contoso.com'
```

Limit discovery to a server OU and change the parallel throttle:

```powershell
.\servers_get_smb.ps1 `
    -SearchBase 'OU=Servers,DC=contoso,DC=com' `
    -ThrottleLimit 8
```

Include special shares and use alternate credentials for WinRM:

```powershell
$Credential = Get-Credential

.\servers_get_smb.ps1 `
    -Credential $Credential `
    -IncludeSpecialShares
```

Use WinRM over HTTPS and custom evidence paths:

```powershell
.\servers_get_smb.ps1 `
    -UseSsl `
    -OutputPath '.\servers_get_smb-results.csv' `
    -CoverageOutputPath '.\servers_get_smb-coverage.csv'
```

##### Output

The default files are:
- `servers_get_smb-results.csv`: share inventory and, when available, share-level ACEs.
- `servers_get_smb-coverage.csv`: one disposition row per discovered server.

The `CollectionMethod` and `PermissionCoverage` fields are essential:
- `WinRM/Get-SmbShare` and `Share ACL collected`: detailed share properties and share-level permission rows were collected.
- `SMB/NetShareEnum` and `Not collected; share inventory only`: share names, types, and comments were enumerated, but share ACLs and local paths were not collected.

Coverage statuses can include:
- `Success`: WinRM collection completed.
- `PartialSuccess`: WinRM collected share data but one or more share-level queries failed.
- `ShareInventoryOnly`: WinRM failed, but `NetShareEnum` successfully inventoried visible shares.
- `SmbAccessDenied`: TCP/445 was reachable, but share enumeration was denied.
- `SmbUnreachable`: SMB was not reachable from the assessment host.
- `WinRmAccessDeniedAndSmbFallbackFailed`: WinRM rejected the account and SMB fallback also failed.
- `WinRmKerberosFailureAndSmbFallbackFailed`: WinRM Kerberos authentication failed and SMB fallback also failed.
- `AllCollectionMethodsFailed`: neither method produced share evidence.

##### Interpretation and limitations
- A share returned by `NetShareEnum` is enumerable to the current session; this does not prove that the share's files are readable or writable.
- Opening a known UNC path and enumerating all shares on the server are different authorization operations. A user may access `\\server\share` while server-wide share enumeration is denied.
- Share-level permissions and NTFS permissions combine to determine effective file access. This script does not calculate effective NTFS authorization.
- The fallback does not recursively enumerate files, open documents, create test files, or change server configuration.
- Print queues can dominate the result count because `NetShareEnum` returns disk shares, print queues, devices, and IPC shares.
- `Unreachable` and timeout results are point-in-time evidence and can reflect stale AD accounts, offline systems, routing, local firewalls, network segmentation, or disabled services.
- Generated CSV evidence can disclose internal server names, share names, printer metadata, comments, and operational information and should not be published.

---
### `gpo_delegation_check2.ps1`

Performs a read-only, domain-wide Group Policy Object delegation assessment. The script enumerates every visible GPO, captures the actual trustee name, domain, SID, SID type, permission level, inheritance state, ownership, and GPO metadata, then de-duplicates the results only after trustee identity is known.

PowerShell 7 remains the required operator shell. Because the Windows GroupPolicy module is not natively compatible with PowerShell 7, the script runs one temporary native Windows PowerShell 5.1 child collector, serializes explicit trustee fields to JSON, and performs normalization, SID resolution, de-duplication, classification, and CSV export in PowerShell 7. This avoids `WinPSCompatSession` output where the trustee may appear only as `Microsoft.GroupPolicy.GPTrustee`.

##### What the script does
- Requires PowerShell 7 on Windows and the GroupPolicy module available to Windows PowerShell 5.1.
- Enumerates all GPOs visible to the current account.
- Collects `GpoRead`, `GpoApply`, `GpoEdit`, `GpoEditDeleteModifySecurity`, and `GpoCustom` entries by default.
- Preserves GPO display name, GUID, status, creation and modification times, and owner.
- Extracts trustee name, domain, SID, and SID type before crossing the process boundary.
- Attempts local SID resolution when the GroupPolicy module returns a trustee name without a SID.
- Records `IdentityResolutionStatus` as `Resolved`, `NameOnly`, or `Unresolved`.
- De-duplicates by GPO, trustee identity, permission, and inheritance state.
- Produces a focused review file for write-capable and custom permissions.
- Separates standard privileged principals from nonstandard write delegations and custom permissions.
- Records one coverage row per GPO, including query failures and unresolved trustee counts.
- Deletes the temporary collector and JSON file after completion.

##### Usage

Run a complete domain-wide assessment with default output paths:

```powershell
Set-Location '.\On-Prem Active Directory'

.\gpo_delegation_check2.ps1
```

Target a specific domain and directory server:

```powershell
.\gpo_delegation_check2.ps1 `
    -Domain 'contoso.com' `
    -Server 'dc01.contoso.com'
```

Collect only higher-impact delegation classes:

```powershell
.\gpo_delegation_check2.ps1 `
    -Permission GpoEdit, GpoEditDeleteModifySecurity, GpoCustom
```

Return the complete structured result set to the pipeline:

```powershell
$Delegation = .\gpo_delegation_check2.ps1 -PassThru

$Delegation |
    Where-Object Permission -in @(
        'GpoEdit',
        'GpoEditDeleteModifySecurity',
        'GpoCustom'
    ) |
    Format-Table GpoDisplayName, TrusteeDomain, TrusteeName, Permission -AutoSize
```

Use custom evidence paths:

```powershell
.\gpo_delegation_check2.ps1 `
    -OutputPath '.\gpo-delegation-all.csv' `
    -ReviewOutputPath '.\gpo-delegation-review.csv' `
    -CoverageOutputPath '.\gpo-delegation-coverage.csv'
```

##### Output

The default files are:
- `gpo_delegation_check2-results.csv`: complete de-duplicated delegation inventory.
- `gpo_delegation_check2-review.csv`: `GpoEdit`, `GpoEditDeleteModifySecurity`, and `GpoCustom` entries with review classifications and rationale.
- `gpo_delegation_check2-coverage.csv`: one status row per GPO, including permissions returned, unique entries exported, unresolved trustee count, and query error.

Review classifications include:
- `ExpectedPrivilegedPrincipal`: write-capable access assigned to a standard privileged principal such as SYSTEM, Domain Admins, Enterprise Admins, or built-in Administrators.
- `OwnerWithWriteDelegation`: the trustee also appears to be the reported GPO owner; continued ownership should be validated.
- `ReviewNonstandardWritePrincipal`: a nonstandard user, group, computer, or service account has write-capable GPO access and should be recertified.
- `ReviewCustomPermission`: `GpoCustom` does not map cleanly to a standard GPMC permission level and requires ACL-level review.

##### Permission levels
- `GpoRead`: the trustee can read the GPO.
- `GpoApply`: the trustee can read and apply the GPO when links, filtering, inheritance, and runtime conditions also place the principal in scope.
- `GpoEdit`: the trustee can modify policy settings but does not receive the complete delete and security-modification permission set represented by full control.
- `GpoEditDeleteModifySecurity`: the trustee can edit settings, delete the GPO, and modify GPO security. This is the highest-impact standard delegation class.
- `GpoCustom`: the ACL does not map to a standard permission level. The exact underlying access mask and object-specific rights must be inspected before impact is concluded.

##### Interpretation and limitations
- Standard administrative entries are expected on many GPOs and should not automatically become findings.
- Direct user delegation, service-account delegation, unresolved SIDs, nonstandard groups, and custom permissions are review leads whose business purpose and effective scope must be validated.
- An unresolved SID may represent a deleted principal, a disconnected trust, or another identity-resolution limitation. Confirm the SID before removing the ACE.
- GPO edit rights matter in proportion to where the GPO is linked and which users or computers can receive it. Delegation by itself does not establish the affected population.
- `GpoApply` and `GpoRead` are commonly used for security filtering and are not inherently dangerous.
- The script does not modify GPO ACLs, resolve GPO links, calculate resultant policy, or remove stale trustees.
- Generated CSV evidence contains internal GPO names, SIDs, trustees, owners, and delegation details and should not be committed publicly.

---
### `whois_islocal_admin2.ps1`

Lists members of the local Administrators group on the machine where the script runs.

---
### `check_blank_password_users.ps1`

Tests AD accounts for blank or username-equal passwords and reports results.

```powershell
.\check_blank_password_users.ps1 -DomainFqdn domain.net
```

---
### `check_PSSession_blank_passwords2.ps1`

Tests whether AD accounts can open a PSSession with a blank password. A PSSession is a persistent, interactive PowerShell connection to a remote computer. It's conceptually similar to a remote desktop session in that you have a "window" into the target machine-but it's strictly text-based. You get a live PowerShell prompt on the remote host, not its full GUI desktop.

---
### `check_smb_settings_all_domain_joined_pc_using_ps_remoting.ps1`

For each domain joined computer, use WinRM to check SMB settings. 

---
### `check_smb_settings_all_domain_joined_pc_using_wmi_and_remote_registry.ps1`

For each domain joined computer, use WMI to check SMB settings.

---
### `inactive_users.ps1`

Finds enabled Active Directory users inactive for a specified number of days (default: 180), excluding the built-in Administrator account.

```powershell
.\inactive_users.ps1
```

---
<a id="is_ldap_signing_enabledps1"></a>

### `is_ldap_signing_enabled.ps1` (Requires PS version 7)

Supply values for the following parameters:
LdapServer: xxx.yyy.net
UserUPN: analyst@yyy.net
Password: *************

---
### `replicate_permissions.ps1`

Audits permissions on an Active Directory user object.
- Accepts a SamAccountName as a parameter.
- Looks up the user's DistinguishedName in AD.
- Retrieves the object's Access Control List (ACL).
- Filters ACL entries to find where that same user (XXX\<UserSamAccountName>) has ExtendedRight privileges.
- Outputs a table showing who holds the right, what object type it applies to, the kind of rights, and whether it's Allow or Deny.
Use this to verify special delegation or extended rights granted to a user against their own AD object.

```powershell
.\replicate_permissions.ps1 -UserName "XXX\yyy"
```
```powershell
.\replicate_permissions.ps1 -UserName "mario@xxx.net"
```

---
### `replicated_rights2.ps1`

Scans Active Directory objects under a specified subtree and reports any entries that grant a particular user elevated permissions.
Identifies which AD objects include access control entries (ACEs) granting the target account any of the following rights:
- GenericAll
- WriteProperty
- ExtendedRight

```powershell
.\replicated_rights2.ps1 -UserAccountName 'XXX\krbtgt' -SearchBase 'DC=xxx,DC=yyy' -Verbose
```

---
### `setNoPreauth.ps1`

Provides a controlled way to disable Kerberos pre-authentication for an Active Directory user by flipping a single bit in their userAccountControl attribute. It also gives you clear visibility into which flags are set on that user object both before and after the change. Modifying the userAccountControl attribute in Active Directory isn't something a standard domain user can do by default. You'll get "Exception calling "SetInfo" with "0" argument(s): "Access is denied."

```powershell
.\setNoPreauth.ps1 "LDAP://CN=Example User,OU=blahblah,OU=bloop,DC=xxx,DC=yyy"
```

---
<a id="ad_audit_scriptps1"></a>

### `AD_Audit_Script.ps1` (Requires PowerSploit! Ergo better to use in PowerShell 5.1 (just run powershell.exe -Version 5.1).)

Creates a report file for you.

---
<a id="gpoaclauditps1"></a>

### `GpoAclAudit.ps1` (Requires PowerSploit! Ergo better to use in PowerShell 5.1 (just run powershell.exe -Version 5.1).)

Audit powerful rights over GPOs. Inactive accounts are shown in red.

```powershell
.\GpoAclAudit.ps1 -DomainName xxx.net
```

---
### `GetUsersAndTheirManagedByMachines.ps1`

Will generate a spreadsheet (AD-UserComputer-Audit.csv) for all users in your AD with computer they manage.

---
### `test_shares_read_write.ps1` 

Given the output from the PowerSploit:
`Invoke-ShareFinder | Export-Csv .\shared_folders.csv -NoTypeInformation`

This script will read the file "shared_folders.csv" and generate "ShareSecurityReport.csv".

Good targets to examine further on your AD are those shares shown as "DISK" and Readable is "TRUE"

---
### `analyze_gpo3.ps1`

Gathers info on the GPO's pushed to your machine.
Loads the GPResult XML from disk
Gets GUIDs
For each extracted GUID, Builds the folder name, if found, scans subfolders for
 - registry.pol (machine)
 - Software installation XMLs 
 - Startup/Logon script
 - Preference XMLs
 - If the GroupPolicy module is loaded, Generates a temporary XML report
 - Build Consolidated Output Object

Step 1: Run `gpresult /x C:\Temp\gpresult.xml /SCOPE COMPUTER`

Step 2: Run `.\analyze_gpo3.ps1 -GPResultXml C:\Temp\gpresult.xml -SysvolRoot "\\your.domain.here\SYSVOL\domain.net\Policies"`

You will see good output. You can get additional details by running:

`Get-GPOReport -Id XXX -ReportType XML`

with the GUIDs produced at step 2.

---
### `lan_audit_full2.ps1`

This is a great tool to uncover secrets on a LAN. Corporations unknowingly share files. Developers unknowingly leave files behind. This script will:
1. Go over each file in the folder and subfolder
2. If it is a spreadsheet or Word or PDF document it will open those as well
3. It will search files for known secret values such as
      1. AWS Access Keys
      2. GitHub Tokens
      3. Private Keys
      4. Etc...a whole lot more

```powershell
.\lan_audit_full2.ps1 "\\somedc.somedomain.net\UNCName\Any Folders" audit_report.csv
```

---
### `CheckWritableAttributesADUsers.py|.ps1`

The Python script uses strictly LDAP3 to enumerate the AD users (use the -dc-ip parameter to specify your Domain Controller IP).
Then it will attempt to write "temp" to attributes to determine if any is writeable.
Although not the most elegent solution - it works! It will write a users.csv file, which should only contain your own AD account-any others are worthy of investigation!
```powershell
python3 CheckWritableAttributesADUsers.py DOMAIN/analyst:'XXX' -dc-ip 1.2.3.4
```

The PowerShell version does the same thing - but with a twist.
Firstly, it will try to use ADWS first before falling back to LDAP.
Secondly, it also produces a ADUsers.csv output file but it contains the "WriteableAttributes" for each user. 
Users with excessive permissions will stand out!

Use with parameters and it will use your current Windows account. You can specify like so:
`-Dc 1.2.0.10 -Out investigate_UsersPS.csv`

or specify other creds like so:

`$cred = Get-Credential domain\otheruser
.\CheckWritableAttributesADUsers.ps1 -Credential $cred`

Use `-PageSize 200` for large directories.

---
### `Test-ADDnsLowPrivWrite.ps1`

Check if your AD is vulnerable to registering a DNS record in an Active Directory DNS zone.
https://www.depthsecurity.com/blog/using-ntlm-reflection-to-own-active-directory/

Usage:
`\Test-ADDnsLowPrivWrite.ps1 -DcHost dc.xxx.net -Verbose`

`\Test-ADDnsLowPrivWrite.ps1 -DcHost dc.xxx.net -UseSSL -Port 636 -Zone xxx.net -Verbose`

`\Test-ADDnsLowPrivWrite.ps1 -DcHost dc.xxx.net -UseSSL -Port 636 -DomainNC 'DC=xxx,DC=net' -Verbose`

You can verify via ADWS in case of output: "[FAIL] VULNERABLE: low-priv add succeeded (record created)."

`
$zoneDn  = 'DC=xxx.net,CN=MicrosoftDNS,CN=System,DC=foo,DC=net'

$label   = '_aclvtest-XXX' <= Change this

$server  = 'dc.xxx.net'

Get-ADObject  -Server $server  -LDAPFilter "(dc=$label)"   -SearchBase $zoneDn -SearchScope Subtree  -Properties dc,dnsRecord,whenCreated,whenChanged,distinguishedName | Format-List distinguishedName,dc,whenCreated,whenChanged


distinguishedName : DC=_aclvtest-XXX,DC=xxx.net,CN=MicrosoftDNS,CN=System,DC=foo,DC=net

dc                : _aclvtest-XXX

whenCreated       : 1/19/2026 12:56:35 PM

whenChanged       : 1/19/2026 12:56:35 PM

`

## --  Section: Generic Directory --
---
<a id="invoke-peedeeeffpdftriage-v151ps1"></a>

### `Set-EdgePqcMode.ps1`


Set-EdgePqcMode.ps1 creates and manages an isolated Microsoft Edge test profile that accepts only TLS 1.3 connections. Modern Edge already prefers TLS 1.3 and offers hybrid post-quantum `X25519MLKEM768` key agreement to compatible servers. The tool's additional control is removal of TLS 1.2 fallback, including legacy static-RSA cipher suites that do not provide forward secrecy.

Normal Edge can advertise TLS 1.2 static-RSA suites such as:
- `TLS_RSA_WITH_AES_128_GCM_SHA256`
- `TLS_RSA_WITH_AES_256_GCM_SHA384`
- `TLS_RSA_WITH_AES_128_CBC_SHA`
- `TLS_RSA_WITH_AES_256_CBC_SHA`

If a legacy server selects a static-RSA suite, recorded traffic can become decryptable after later theft or cryptanalytic recovery of the server's corresponding RSA private key. TLS 1.3 removed static-RSA key exchange and uses ephemeral key establishment. Consequently, later compromise of the server certificate's RSA private key alone cannot decrypt previously recorded TLS 1.3 sessions.

On compatible servers, Edge can additionally negotiate `X25519MLKEM768`, which combines classical X25519 with ML-KEM-768. The script does not enforce hybrid post-quantum key exchange exclusively. Classical X25519 fallback remains available inside TLS 1.3 for compatibility.

#### What the tool does
- Creates a dedicated Edge shortcut named **Microsoft Edge - TLS 1.3 Safe**.
- Uses an isolated browser profile under the current user's local application-data directory.
- Launches Edge with TLS 1.3 as both the minimum and maximum protocol version.
- Optionally disables QUIC so validation uses TCP/TLS rather than HTTP/3.
- Reports the installed Edge version and relevant post-quantum policy state.
- Preserves Edge's built-in hybrid post-quantum negotiation where supported.
- Allows reversible enable, status, disable, and optional profile-cleanup workflows.
- Keeps sensitive Edge NetLog capture disabled by default and enables it only through `-CaptureNetLog`.
- Does not change Windows-wide Schannel configuration or the user's normal Edge profile.

#### Usage

Create the isolated TLS 1.3-only profile, disable QUIC for deterministic validation, and launch Edge:

```powershell
Set-Location '.\generic'
.\Set-EdgePqcMode.ps1 -Enable -DisableQuic -Launch
```

Display the current configuration:

```powershell
.\Set-EdgePqcMode.ps1 -Status
```

Remove the shortcut and state while retaining the isolated browser profile:

```powershell
.\Set-EdgePqcMode.ps1 -Disable
```

Remove the shortcut, state, isolated profile, and local test artifacts:

```powershell
.\Set-EdgePqcMode.ps1 -Disable -CleanupTestProfile
```

Capture a sensitive Edge NetLog only when connection-level troubleshooting requires it:

```powershell
.\Set-EdgePqcMode.ps1 -Enable -DisableQuic -CaptureNetLog -Launch
```

#### Validated behavior

Validation with Microsoft Edge 158 demonstrated:
- TLS 1.3 and `X25519MLKEM768` negotiated successfully with a compatible Cloudflare endpoint.
- A TLS 1.2-only badssl.com endpoint was rejected with `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`.
- The badssl.com static-RSA endpoint was rejected with `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`.
- Normal Edge continued to reach the same TLS 1.2 and static-RSA test endpoints.
- QUIC-disabled testing used HTTP/2 over TCP.

These results establish the intended differential behavior for the tested Edge version and endpoints. Browser behavior, command-line support, server configuration, middleboxes, and diagnostic services can change, so validation should be repeated after material browser updates.

#### Interpretation and limitations
- Every successful connection through the isolated profile must use TLS 1.3 when the Edge command-line override is honored.
- TLS 1.3 provides forward secrecy against later compromise of the server certificate's RSA private key because that key authenticates the handshake but does not derive the ephemeral traffic keys.
- This does not guarantee that data can never be decrypted. Endpoint compromise, session-key capture, browser compromise, implementation defects, and future cryptanalytic advances remain separate risks.
- `X25519MLKEM768` adds hybrid post-quantum key exchange only when the server and network path support it.
- A successful TLS 1.3 connection may use classical X25519 rather than ML-KEM while still retaining forward secrecy against later certificate-key compromise.
- The tool does not enable Encrypted Client Hello, encrypted DNS, certificate pinning, stronger server-side configuration, or protection of cookies and access tokens.
- TLS 1.3-only operation can break legacy sites, TLS inspection products, captive portals, appliances, and diagnostic services that support only TLS 1.2.
- Sensitive NetLog files can contain URLs, headers, and private browsing metadata. Do not commit them to a repository or share them without review.
- The script creates an optional Edge launcher. It does not become the Windows default browser, so links opened from Outlook, Teams, or other applications continue to use the registered default browser.

### `Invoke-PeeDeeEffPdfTriage-v1.5.1.ps1`

**Requires:**  `qpdf.exe` available in `PATH`

PeeDeeEff is a local-only, evidence-oriented PDF triage utility. It inspects every file in an operator-supplied folder, distinguishes PDF content from non-PDF content, invokes qpdf for structural and object-aware analysis, validates selected active-content indicators, and exports timestamped CSV and JSON evidence. Document content is not uploaded or executed.

A passing result means only that the selected checks did not detect a reportable indicator. PeeDeeEff does not replace antimalware scanning, EDR, sandbox detonation, content disarm and reconstruction, application-side content controls, or manual review.

#### What the tool does

- Calculates SHA-256 for every discovered file and identifies duplicate-hash groups.
- Detects PDF content from the `%PDF-` signature instead of trusting the extension.
- Records ordinary non-PDF inputs as `NOT A PDF` without invoking qpdf.
- Rejects `.pdf` files that do not contain a PDF signature.
- Runs `qpdf --check` and records warning classifications and full evidence.
- Uses qpdf JSON v2 without stream data for object-aware action analysis.
- Records encryption revision, opening-password behavior, and exact PDF permissions.
- Treats permission-only encryption with an empty user password as informational.
- Detects JavaScript, Launch, SubmitForm, remote-document, URI, and named actions.
- Separates recognized Adobe date-field validation JavaScript from unclassified or higher-risk JavaScript.
- Extracts Launch action object references and target evidence when available.
- Validates the `MZ` to `e_lfanew` to `PE\0\0` relationship before reporting a Windows Portable Executable structure.
- Displays verbose, color-coded progress and per-check results.
- Exports timestamped CSV and JSON evidence under `PeeDeeEff-Results`.
- Includes regression tests for case-distinct JSON keys, recognized Adobe JavaScript, Launch target extraction, and non-PDF handling.

#### Dispositions

- **PASS FIRST-LINE CHECKS:** Analysis completed and no selected reportable indicator was detected.
- **REVIEW:** Low-priority structural or conformance evidence warrants review.
- **MANUAL REVIEW:** Active content was confirmed but classified as known or context-dependent.
- **QUARANTINE / MANUAL REVIEW:** Higher-risk or unresolved active content was identified, including Launch actions, unclassified JavaScript, selected high-risk JavaScript primitives, SubmitForm actions, a validated Windows PE structure, or a fatal qpdf result.
- **ANALYSIS INCOMPLETE:** Required object-aware or normalization analysis did not complete.
- **NOT A PDF:** The input did not contain a PDF signature and was not named with a `.pdf` extension.
- **REJECT:** The file used a `.pdf` extension but no PDF signature was found within the first 1024 bytes.
- **ERROR:** The file could not be processed because of an operational error.

#### Prerequisites

- PowerShell 7 or later.
- qpdf installed and resolvable through `Get-Command qpdf`.
- Read access to the target files and write access to the output directory.
- Sufficient temporary disk space for qpdf JSON and normalized-PDF artifacts.

Verify the prerequisites:

```powershell
$PSVersionTable.PSVersion

Get-Command qpdf |
    Format-List Name, Source

qpdf --version
```

Install qpdf when required:

```powershell
winget install `
    --id QPDF.QPDF `
    --exact `
    --accept-package-agreements `
    --accept-source-agreements
```

#### Usage

Run against a folder containing PDFs or mixed file types:

```powershell
Set-Location '.\generic'

.\Invoke-PeeDeeEffPdfTriage-v1.5.1.ps1 `
    -Path 'C:\Path\To\Document-Intake'
```

Run the built-in regression checks before processing:

```powershell
.\Invoke-PeeDeeEffPdfTriage-v1.5.1.ps1 `
    -Path 'C:\Path\To\Document-Intake' `
    -RunSelfTest
```

Inspect subdirectories recursively:

```powershell
.\Invoke-PeeDeeEffPdfTriage-v1.5.1.ps1 `
    -Path 'C:\Path\To\Document-Intake' `
    -Recurse
```

Use a separate evidence directory:

```powershell
.\Invoke-PeeDeeEffPdfTriage-v1.5.1.ps1 `
    -Path 'C:\Path\To\Document-Intake' `
    -OutputDirectory 'C:\SecurityEvidence\PeeDeeEff' `
    -MaxReadMB 1024 `
    -EvidenceLength 2000
```

Review the complete comment-based help:

```powershell
Get-Help .\Invoke-PeeDeeEffPdfTriage-v1.5.1.ps1 -Full
```

#### Output

By default, the script creates `PeeDeeEff-Results` beneath the assessed folder and writes:

- `PeeDeeEff-Results-YYYYMMDD-HHMMSS.csv`
- `PeeDeeEff-Results-YYYYMMDD-HHMMSS.json`

Evidence includes file identity and SHA-256, duplicate-group size, PDF signature and header offset, qpdf status and warnings, analysis completeness, encryption and permission details, JavaScript classifications, action objects and targets, normalized-content PE evidence, final disposition, findings, informational observations, and operational errors.

### `kickoff.ps1`

Configures common PowerShell prerequisites used by scripts in this repository. The script can install or update required modules and can set up PowerSploit when run from Windows PowerShell 5.1 after the PowerSploit repository has been cloned locally.

Run from the repository root:

```powershell
.\kickoff.ps1
```

---
### `Check-ArtexSetup.ps1`

Checks whether Docker Desktop and Ollama are installed and ready for a local ARTEX deployment. The script reports Git, Docker, Docker Compose, Ollama, LLM model, repository, branch, commit, container, and listener details. If ARTEX is not already present at the configured repository path, the script explains the expected location and asks before cloning it. Existing installations and running containers are handled without creating a duplicate clone.

Run the setup and open the local ARTEX interface:

```powershell
Set-Location '.\generic'
.\Check-ArtexSetup.ps1 -OpenBrowser
```

Use a different repository location or installed Ollama model when required:

```powershell
.\Check-ArtexSetup.ps1 `
    -RepositoryPath 'C:\Tools\ARTEX' `
    -OllamaModel 'your-installed-model'
```

Docker Desktop and Ollama must already be installed and operational. When either prerequisite is unavailable, the script reports why the environment is not ready and provides the applicable installation resource rather than attempting automated debugging.

### `Start-ArtexAssessment.ps1`

**CLI-driven offensive-security validation framework | ARTEX + PowerShell + Docker Desktop + local Ollama**

[View `Start-ArtexAssessment.ps1` on GitHub](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Start-ArtexAssessment.ps1)

`Start-ArtexAssessment.ps1` (v3.1.0; version stored inside the script) is a PowerShell 7+ REST API launcher for repeatable, authorized security-control validation. It authenticates to a local ARTEX deployment, reads an operator-authored assessment prompt, creates an ARTEX task, monitors its progress, and saves available task evidence to a local campaign directory. ARTEX coordinates planning and isolated workers with a locally hosted Ollama model. Defensive telemetry must be independently correlated with the assessment by the operator or SOC; a task's success or failure alone does not prove detection, blocking, or exploitability.

#### Assessment Prompt Library

**A key advantage is that assessment behavior is defined through reusable text-based prompts, not hardcoded inside the launcher.** Teams can select an authorized target and tailor the prompt's exact scope, permitted activity, rate/worker limits, evidence requirements, and expected defensive telemetry. `-Profile` is only a label; the prompt file defines the test. Suggested prompt-library entries (examples, not bundled files or guaranteed detection coverage):

| Example prompt | Controlled validation objective | Potential defensive telemetry |
|---|---|---|
| `Cloudflare-AOF.txt` | HTTPS reconnaissance and WAF enforcement | Cloudflare security events and Ray IDs |
| `SSH-AOF.txt` | SSH service identification on TCP/22 | FortiGate, FortiAnalyzer, SOC |
| `RDP-AOF.txt` | Limited RDP connection testing | FortiGate, CrowdStrike |
| `SMB-AOF.txt` | SMB service reconnaissance | CrowdStrike, network logs |
| `DNS-AOF.txt` | DNS query visibility | DNS resolver/security logs |
| `VPN-AOF.txt` | VPN connectivity monitoring | FortiGate, FortiAnalyzer |

Prompts must constrain targets and activity, and ARTEX's native scope/approval policies must also be configured. Avoid committing internal target lists, credentials, and assessment evidence to a public repository.

#### Prerequisites and setup

1. Install **PowerShell 7+**, **Git**, **Docker Desktop** with a working Linux engine, and **Ollama** with a compatible locally available model.
2. Clone/configure the upstream [ARTEX repository](https://github.com/BaaRai/ARTEX) (default local path `C:\Tools\ARTEX`); ARTEX uses PostgreSQL and containerized components.
3. **Run [Check-ArtexSetup.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/Check-ArtexSetup.ps1) first.** It is the companion setup/readiness tool for Docker, ARTEX, PostgreSQL, Ollama and Docker Desktop isolation. Confirm the ARTEX health endpoint is responding before launching tasks. ARTEX's configured LLM must be reachable *from ARTEX*, not merely from the Windows host.
4. Have an ARTEX login credential available. The launcher requests the password interactively; it does not save the password or bearer token to disk.
5. Prepare a UTF-8 `.txt` prompt defining the approved target, exact protocol/port, activity, stop conditions, and evidence requirements. Coordinate any active testing with the responsible team/SOC.

Example setup validation:

```powershell
.\Check-ArtexSetup.ps1 -RepositoryPath 'C:\Tools\ARTEX' -SkipGitUpdate -SkipBuild
.\Start-ArtexAssessment.ps1 -PreflightOnly
```

#### Parameters and limits (v3.1.0)

| Parameter | Meaning | Default / allowed values |
|---|---|---|
| `-PreflightOnly` | Checks ARTEX health, login, and read-only task-list API; creates no task. | Default mode when no action switch is supplied. |
| `-Start` | Creates an assessment task from the prompt; ARTEX begins its asynchronous workflow. | Requires `-Domain` and `-PromptFilepath`. |
| `-Status` | Reconnects to an existing task for monitoring and evidence export; does **not** create another task. | Requires `-TaskId`. |
| `-TaskId` | ARTEX task identifier for `-Status`. | Integer **1 to 2,147,483,647**. |
| `-Domain` | Target hostname or URI (e.g. `https://example.org`, `ssh://ssh.example.org:22`). | Required with `-Start`; must also appear in prompt. |
| `-PromptFilepath` | Local path to a complete assessment prompt `.txt`. | Required with `-Start`. |
| `-RepositoryPath` | Local ARTEX source directory used for readiness validation. | `C:\Tools\ARTEX`. |
| `-ArtexUrl` | Local ARTEX API address. | `http://127.0.0.1:8787`; this version accepts only local HTTP endpoints. |
| `-CampaignOutputFolder` | Parent folder for timestamped campaign evidence. `-CampaignRoot` remains an alias. | `C:\Tools\ARTEX-Campaigns`. |
| `-Profile` | Campaign metadata/name label, **not** a built-in assessment template. | `Custom`; 1–50 characters, beginning with a letter; letters, digits, `_`, `-`. |
| `-PollSeconds` | Interval between status requests. | Default **15**; minimum **10**, maximum **3,600** seconds. |
| `-MaxMonitorMinutes` | How long the PowerShell process waits for terminal task status. | Default **30**; minimum **1**, maximum **720 minutes (12 hours)**. |
| `-TaskTimeoutSeconds` | ARTEX execution time limit **at task creation**. | Default **1,800**; minimum **600**, maximum **86,400 seconds (24 hours)**. Applies to `-Start`, not `-Status`. |
| `-Username` | ARTEX account used for API login. | `ARTEX`. |
| `-NoMonitor` | Skip waiting for task completion; export the currently available snapshot. | Off by default. |

**Two independent time limits:** `-MaxMonitorMinutes` stops only the CLI watcher; ARTEX may continue running. `-TaskTimeoutSeconds` is sent when the task is created and can terminate the ARTEX task. Omitting either parameter uses its default; `999999` is not accepted. There is no unlimited-wait mode in v3.1.0. To resume monitoring, use `-Status` with the existing task ID rather than launching another `-Start`.

#### Usage

From the `generic` directory, validate without creating a task:

```powershell
.\Start-ArtexAssessment.ps1 -PreflightOnly
```

Start a controlled HTTPS assessment with the **maximum supported** execution and monitoring limits (use smaller limits for brief tests):

```powershell
.\Start-ArtexAssessment.ps1 `
    -Start `
    -Domain 'https://example.org' `
    -PromptFilepath 'C:\SecurityTesting\Prompts\Cloudflare-AOF.txt' `
    -Profile CloudflareDetection `
    -CampaignOutputFolder 'C:\SecurityTesting\ARTEX-Campaigns' `
    -MaxMonitorMinutes 720 `
    -TaskTimeoutSeconds 86400
```

Start a narrowly scoped SSH assessment:

```powershell
.\Start-ArtexAssessment.ps1 `
    -Start `
    -Domain 'ssh://ssh.example.org:22' `
    -PromptFilepath 'C:\SecurityTesting\Prompts\SSH-AOF.txt' `
    -Profile SSHDetection `
    -CampaignOutputFolder 'C:\SecurityTesting\ARTEX-Campaigns'
```

**Resume monitoring an existing task** (example task ID `4`; no new task is created):

```powershell
.\Start-ArtexAssessment.ps1 `
    -Status `
    -TaskId 4 `
    -CampaignOutputFolder 'C:\SecurityTesting\ARTEX-Campaigns' `
    -MaxMonitorMinutes 30
```

#### Approval gates and operator interaction

The launcher explicitly creates tasks with **target gate enabled** (`target_gate=true`) and **Turbo disabled** (`turbo=false`). ARTEX may still pause to request approval for a target or intercepted command. **The operator must review and approve or deny these requests in the ARTEX web GUI** at the local `-ArtexUrl`; the PowerShell launcher does not auto-approve or bypass them. A running or waiting task may therefore require GUI interaction even though task creation and monitoring are CLI-driven. Approval controls, target scope, and worker isolation are distinct from the prompt's natural-language instructions.

#### Output and limitations

Each run creates a timestamped campaign directory beneath `-CampaignOutputFolder` containing the prompt copy (on `-Start`), campaign/task metadata, available task/goal/scope/coverage/egress JSON snapshots, `task-progress.jsonl` when monitoring, and `execution-summary.json`. Some optional endpoints may return errors; the script reports those as unavailable. **Full findings exports, worker transcripts, and raw network/HTTP evidence are not yet implemented by this launcher.** A `done` status is not proof that requests reached the target; correlate ARTEX tool/traffic evidence with independent defensive logs. Keep the resulting files private when they contain internal targets or assessment details.

### `Test-Feeds3.ps1`

Performs a lightweight, read-only reachability comparison using current OpenPhish URL indicators and IPSum IP indicators. The script is intended to help assess whether a machine's DNS, network, browser-independent filtering, firewall, or upstream security controls appear to prevent connections to sampled threat-intelligence indicators.

The tool reports **reachable** and **not reachable** rather than claiming that every failed connection was blocked. DNS resolution failure, NRPT, secure DNS, firewalls, routing, server shutdown, feed churn, hosting-provider takedown, or a closed TCP port can all produce a not-reachable result.

#### Intelligence sources

1. **OpenPhish Community Feed**  
   `https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt`

   Supplies phishing URLs. The test extracts each URL's hostname and advertised HTTP or HTTPS port, deduplicates hostname-and-port combinations, and performs a TCP reachability test.

2. **IPSum**  
   `https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt`

   Supplies suspicious or malicious IP addresses compiled from multiple public lists. The script tests each sampled IP on TCP ports 80 and 443 and records one result per IP.

URLhaus is no longer used. Its former unauthenticated CSV download endpoint returned HTTP 410 Gone, and URLhaus bulk exports now require a different authenticated workflow.

#### What the tool does

- Downloads both current feeds at runtime.
- Uses the first 25 feed entries per source when `-Quick` is specified.
- Deduplicates repeated OpenPhish hostname-and-port combinations.
- Counts each IPSum IP as one indicator even though ports 80 and 443 may both be tested.
- Supports a configurable TCP timeout through `-TimeoutMs`.
- Verifies that summary accounting is internally consistent before returning success.
- Returns exit code `0` after a consistent completed run and exit code `2` if the final accounting does not reconcile.

#### Usage

Run a quick test using up to 25 entries from each feed:

```powershell
Set-Location '.\generic'

.\Test-Feeds3.ps1 -Quick
```

Use a longer TCP timeout when the network is slow or heavily filtered:

```powershell
.\Test-Feeds3.ps1 `
    -Quick `
    -TimeoutMs 3000
```

Check the process exit code immediately after execution:

```powershell
$LASTEXITCODE
```

#### Interpreting results

A valid summary satisfies both equations:

```text
Unique entries tested + duplicates skipped = entries scheduled
Reachable results + not reachable results = unique entries tested
```

Important limitations:

- **Not reachable is not proof of filtering.** The destination may be offline, removed, unroutable, or not listening on the tested port.
- **Reachable is not proof of compromise or exploitability.** It means only that the TCP connection succeeded at test time.
- **IPSum is not a DNS-filtering test.** IPSum uses literal IP addresses, so DNS filtering and NRPT cannot affect those direct-IP tests.
- OpenPhish and IPSum are dynamic feeds. Different runs can produce different indicators and results.
- The script does not browse phishing pages, submit credentials, download payloads, or attempt exploitation.

---
### `Base64Tool.ps1`

```powershell
.\Base64Tool.ps1 -InputString 'SGVsbG8gV29ybGQh'
```

Equivalent to 
```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('SABlAGwAbABvACAAVwBvAHIAbABkACEA'))
.\Base64Tool.ps1 -InputString 'Hello World!' -Encode
```
Equivalent to 
```powershell
[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Hello World!'))
```

---
### `domains2ipsipv4Only.ps1`

Given a list of domains, provides DNS info. I use it in combination with the domains in a tenant to get info on them (is it on wix, aws, etc..)

First get domains from tenant:
```powershell
az rest --method GET --uri "https://graph.microsoft.com/v1.0/domains" --headers "Content-Type=application/json" --query "value[].{Name:id,IsVerified:isVerified,AuthType:authenticationType}" -o table > all_domains.txt
```
Results piped to all_domains.txt which we will feed into the script like so:
```powershell
.\domains2ipsipv4Only.ps1 -InputPath all_domains.txt -OutputPath ips.txt
```

---
### `DisableWindowsDefender.ps1`

Disables Windows Defender Services. Need to run as admin.

If you want to automatically do so after every reboot & login event, run this PowerShell to create a Scheduled Task which will run that .ps1 for you under SYSTEM.
```powershell
$Action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\Users\analyst\DisableWindowsDefender.ps1"'
$Triggers = @(
  New-ScheduledTaskTrigger -AtStartup
  New-ScheduledTaskTrigger -AtLogOn
)
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
Register-ScheduledTask -TaskName "Git-PostLogonScript" -Action $Action -Trigger $Triggers -Principal $Principal -Description "Run post-logon script elevated"
```

---
### `SetAdaptorMetricWired_Highest.ps1`

Set interface metrics for physical adapters only.
- Disconnected physical adapters => metric 100
- Connected physical adapters => metric 10 (except when both wired+wifi are Up: wired=10, wifi=50) Like the name says, prefer wired over wifi
- Use -Trial to preview planned changes without applying them

Use like so to see what changes it will perform without applying them:
```powershell
.\SetAdaptorMetricWired_Highest.ps1 -Trial
```

---
### `crt_enum.ps1`

Enumerates certificate-transparency and aggregated subdomain data from crt.sh and crt.name, then tests common TCP ports and performs basic HTTP(S) fingerprinting.

```powershell
cat t.csv
Asset Name
foo.com

.\crt_enum.ps1 -CsvPath .\t.csv
```

---
### `Set-DynamicNrptDomainBlock.ps1`

**Requires:** An elevated session

Creates and maintains local Windows Name Resolution Policy Table (NRPT) sinkhole rules for validated malicious or high-risk DNS namespaces. The script downloads current intelligence, merges all remote feeds with the local known-bad list, normalizes and deduplicates entries in memory, applies the local allow-list, and transactionally replaces only the NRPT rules owned by the tool.

Every managed rule uses:

- **Comment tag:** `RMMBlockTest`
- **Sinkhole DNS server:** `127.0.0.1`

Rules created by Group Policy, Intune, VPN software, Windows, or another application are preserved.

##### Intelligence sources

1. **LOLRMM RMM domains**  
   [LOLRMM RMM domain feed](https://lolrmm.io/api/rmm_domains.csv)  
   Provides domains associated with remote monitoring and management products. RMM products are dual-use, so approved organizational services should be added to the local allow-list before execution.

2. **Phishing.Database permanent domains**  
   [Phishing.Database permanent-domain feed](https://raw.githubusercontent.com/Phishing-Database/phishing/master/additions/permanent/domains.list)  
   Provides community-maintained phishing-domain intelligence.

3. **OpenPhish Community Feed**  
   [OpenPhish Community Feed](https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt)  
   Provides complete phishing URLs. The script extracts and blocks only the exact DNS hostname from each URL. It does not derive or block a shared-hosting apex such as `pages.dev`, `github.io`, `vercel.app`, `blogspot.com`, or `weebly.com`.

4. **Helpdesk campaign domains, November 2026**  
   [Helpdesk campaign domain feed](https://raw.githubusercontent.com/anuragmalwranalysis/IOC/main/helpdesk%20Domain%20List%20-%20Nov%202026)  
   Provides campaign-specific Helpdesk-themed phishing indicators.

5. **ThreatDefence agentic-framework IOC domains**  
   [ThreatDefence agentic attack domain feed](https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/domains.txt)  
   Provides medium- and high-confidence domain indicators associated with reported agentic attack frameworks and related campaigns. This is IOC-domain coverage, not universal prevention of agentic attacks.

6. **Ohey web-threat statistics IOC fields**  
   [Ohey web-threat statistics JSON](https://ohey.ca/threats/stats.json)  
   Version 2.7.1 downloads the JSON and uses an iterative, stack-based parser to extract only explicit host, domain, hostname, URL, and sample-URL fields. It accepts common defanged forms such as `[.]`, `hxxp://`, and `hxxps://`, reduces URLs to exact DNS hosts, and avoids recursive traversal so large or deeply nested JSON does not cause a PowerShell call-depth overflow. If the schema exposes no usable IOC fields, the script stops before modifying existing NRPT rules.

7. **Local operator-maintained known-bad list**  
   Accepts plain domains or complete URLs. URLs are reduced to exact DNS hosts before validation. Version 2.7.1 contains 42 manually reviewed entries covering documented phishing, ClickFix, agentic-framework, fraudulent-bank, and malicious backend infrastructure.

The default allow-list contains 13 approved domains and protects each listed domain plus its subdomains. Version 2.7.1 adds `fortra.com` to prevent upstream-feed false positives from blocking the legitimate Fortra domain.

##### Run the script

Run from an elevated PowerShell session:

```powershell
Set-Location '.\generic'
.\Set-DynamicNrptDomainBlock.ps1
```

Suppress per-domain progress while retaining stage and summary output:

```powershell
.\Set-DynamicNrptDomainBlock.ps1 -NoProgress
```

Review rules created by the script:

```powershell
Get-DnsClientNrptRule |
    Where-Object Comment -eq 'RMMBlockTest' |
    Select-Object DisplayName, Namespace, NameServers, Comment
```

Remove all rules owned by the script:

```powershell
.\Set-DynamicNrptDomainBlock.ps1 -Remove
```

##### Scheduling

The script is suitable for scheduled execution after interactive validation. A scheduled task should run elevated, use `-NoProgress`, start only when networking is available, and preserve the previous catalog when a mandatory feed cannot be validated.

```powershell
pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "C:\Tools\PowerShell-Scripts\generic\Set-DynamicNrptDomainBlock.ps1" -NoProgress
```

#### easy.ps1 - EASE (External Attack Surface Risk Engine)

**Version:** v0.12.6 (version stored inside `generic/easy.ps1`)  
**Source:** [generic/easy.ps1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/easy.ps1)  
**Companion module:** [generic/AssetAttributionEngine.psm1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/AssetAttributionEngine.psm1)

EASE is a PowerShell 7, evidence-first, external attack-surface investigation-priority engine. It processes **the entire supplied asset inventory**, normalizes hostnames and service labels, optionally resolves DNS and tests mapped TCP candidates, collects passive banners, correlates candidate products with NVD CPE/CVE records, enriches candidate intelligence with CISA KEV, VulnCheck KEV and FIRST EPSS, evaluates HTTP-path Cloudflare and managed-hosting evidence, and exports complete, auditable **CSV datasets**. EASE does not create a narrative security report or automatically launch exploits.

> **Guiding principle:** One confirmed meaningful exposure should matter more than dozens of speculative CVE matches. The absence of a known CVE is **not** the absence of risk. A reachable database, RDP endpoint, SSH service, or administrative interface may warrant investigation even with no applicable CVE. Conversely, 100 candidate CVEs do not automatically outrank one independently confirmed, actively exploited vulnerability. **This is the design objective; see the implemented scoring and current applicability limitations below.**

##### Workflow

1. **Input CSV** (fixed, validated schema).
2. **Normalize all assets** and recognized service labels.
3. **Resolve DNS and correlate infrastructure** (when `-ResolveDns` is enabled).
4. **Deduplicate eligible network checks** while preserving hostname-specific application evidence.
5. **Validate TCP candidates** (when `-ValidateTcp` is enabled); eligible web hostnames with no mapped service candidates receive 80/443 candidates by default.
6. **Collect passive service banners** (with `-IdentifyServices` and `-EnrichBanners`).
7. **Identify candidate products and versions** from observed banners.
8. **NVD CPE/CVE correlation**, using the shared module; a version/CPE match is not proof of an installed, vulnerable component.
9. **CISA KEV / VulnCheck KEV / FIRST EPSS** enrichment of candidate CVEs.
10. **Qualify CVE applicability and evidence confidence**, including optional operator evidence, without automatically promoting claims to confirmed vulnerabilities.
11. **Evaluate observed exposure**, including hostname-aware HTTP/HTTPS responses, Cloudflare public-path evidence, and managed-platform attribution.
12. **Calculate explainable investigation priority** using the tables below.
13. **Export complete CSV datasets** for review, independent recalculation, filtering, and downstream assessment workflows.

Stages depend on the selected switches and available evidence. DNS, TCP, banners, NVD, and HTTP checks are not all performed when their prerequisites or switches are absent. EASE is an investigation-priority tool, not a full vulnerability scanner.

##### Input: fixed CSV columns

Supply a UTF-8 CSV with **all seven exact headers** below. No column-map JSON or column-mapping parameter exists. EASE stops with an explicit missing-column error **before network activity** when the schema is invalid.

| Required header | Purpose |
|---|---|
| `Asset Name` | Hostname or IP address to assess. |
| `Service` | Inventory service label(s), e.g. `DB`, `FTP`, `Mail`, `DNS`, `Remote connection`, `VPN`. |
| `Risk Score` | Source inventory metadata; **excluded from EASE's priority calculation**. |
| `Importance` | Source business context; not independently verified or used as a scoring multiplier. |
| `Tags` | Inventory context; not proof of a vulnerability. |
| `Hosting Provider` | Source-provided hosting metadata; does not by itself establish patch responsibility. |
| `Asset Type` | Source asset classification. |

Example **synthetic** input (replace with an authorized inventory; these rows are illustrative, not observed assets):

```csv
Asset Name,Service,Risk Score,Importance,Tags,Hosting Provider,Asset Type
example.org,DB,70,High,,Unknown,Domain
portal.example.org,,20,Medium,,Unknown,Domain
```

EASE processes all supplied rows, but only recognized service labels generate their mapped candidates. When `-WebCoverage` is enabled (default), eligible hostname groups without mapped candidates receive TCP/80 and TCP/443. **It does not add both ports to every hostname**, and it does not perform UDP checks. TCP candidates are hypotheses about what to test, not assertions that a service is open.

##### Usage (PowerShell 7)

Place `easy.ps1` and `AssetAttributionEngine.psm1` together in `generic/`. The shared module centralizes NVD and threat-intelligence access, Cloudflare response interpretation, and hosting attribution. Internet access is needed for live feeds and external targets; API tokens are read from environment variables, not embedded in the repository.

```powershell
Set-Location '.\generic'
.\easy.ps1 `
    -AssetsCsv '.\assets.csv' `
    -OutputFolder '.\EASE-Output' `
    -ResolveDns `
    -ValidateTcp `
    -IdentifyServices `
    -EnrichBanners `
    -TcpTimeoutMilliseconds 1500 `
    -DelayMilliseconds 100
```

For authenticated VulnCheck KEV and NVD API access, configure the environment variables `VULNCHECK_API_TOKEN` and `NVD_API_KEY` in your session when available. Never commit credentials, production inventories, or scan results.

**Selected options:**

| Parameter | Behavior / default |
|---|---|
| `-AssetsCsv` | **Required** fixed-schema input CSV. |
| `-OutputFolder` | CSV destination; default `EASE-Output` under the current directory. |
| `-ResolveDns` | Enable DNS resolution and IP correlation. |
| `-ValidateTcp` | Enable mapped TCP connectivity checks. |
| `-IdentifyServices` | Enable passive service-identification work. |
| `-EnrichBanners` | Enable banner-based product and NVD candidate enrichment. |
| `-WebCoverage` | Enabled by default; add web candidates only for eligible hostname groups without mapped ports. |
| `-HttpTimeoutSeconds` | HTTP timeout, default **8** (allowed 2–60). |
| `-TcpTimeoutMilliseconds` | TCP timeout, default **1,500 ms** (allowed 100–10,000). |
| `-DelayMilliseconds` | Delay between network checks, default **100 ms**. |
| `-MaxTcpChecks` / `-MaxBannerChecks` / `-MaxNvdProductLookups` | **0 means unlimited** (default); nonzero values bound their respective work. |
| `-ApplicabilityEvidenceCsv` | Optional operator-supplied CVE prerequisite/evidence input. |
| `-EnrichCvesCsv` | Optional independently sourced `Asset,CPE` CSV for candidate enrichment. |
| `-ForceFeedRefresh` | Refresh shared threat-intelligence feed caches. |

##### Explainable investigation-priority scoring

**Current v0.12.6 formula** (prior to any independently confirmed-applicability override):

`Priority = max(0, 100 × T + 2 × W + min(8, 2 × N) + min(4, K) − C − H)`

The components are *investigation-priority points*, not CVSS, a probability, or an independently calibrated risk measure. Candidate-CVE **counts contribute zero points**; the input `Risk Score` contributes zero points.

**Evidence tier `T` (dominant term)**

| T | Exported `RiskPriorityTier` | Meaning | Base points |
|---:|---|---|---:|
| 0 | `NotTested` | No TCP checks performed; exposure unknown, **not safe**. | 0 |
| 1 | `TestedInconclusive` | TCP checks attempted; reachability not established. | 100 |
| 2 | `ObservedReachability` | At least one TCP connection succeeded; protocol security unverified. | 200 |
| 3 | `SensitiveEndpointReachable` | TCP succeeded on a mapped sensitive candidate port. | 300 |

A reachable port is **not** proof of exploitable software or successful authentication. Tier 3 outranks lower tiers because direct evidence of sensitive reachability dominates candidate intelligence. The optional applicability path reserves a `ConfirmedApplicableVulnerability` tier with a score floor of **400**, but the built-in evidence classifier currently produces `Likely`, `Inconclusive`, or `NotApplicable`, **not automatic `Confirmed`**. Thus this override is not demonstrated by the default run and should not be presented as fully validated.

**Highest reachable-port weight `W`** (take the maximum, not the sum)

| W | TCP ports | Context |
|---:|---|---|
| 10 | 3389, 1433, 3306, 5432, 445, 2375, 6379 | RDP, database, SMB, Docker, Redis candidates. |
| 9 | 5985, 5986, 9200 | WinRM and Elasticsearch candidates. |
| 8 | 135, 5900 | RPC endpoint mapper, VNC candidates. |
| 7 | 22, 2222 | SSH candidates. |
| 6 | 21 | FTP candidate. |
| 5 | 5357 | Windows service candidate. |
| 3 | 443 | HTTPS candidate. |
| 2 | 80, 25, 465, 587, 993, 53 | HTTP, mail, DNS candidates. |
| 2 | Other reachable candidate port | Default fallback weight. |

**Distinct sensitive ports `N`**

| Distinct reachable sensitive-port count | `min(8, 2 × N)` |
|---:|---:|
| 0 | 0 |
| 1 | 2 |
| 2 | 4 |
| 3 | 6 |
| 4 or more | 8 (cap) |

Sensitive ports counted for `N`: **21, 22, 135, 445, 1433, 2222, 2375, 3306, 3389, 5432, 5357, 5900, 5985, 5986, 6379, 9200**. Duplicate aliases or multiple CVE matches do not increase this distinct-port term.

**Threat-intelligence tie-break `K`**

| Candidate signal | Raw signal | Actual maximum contribution |
|---|---:|---:|
| One or more **direct** candidate CISA KEV matches | 8 | **4** |
| Otherwise, one or more direct candidate VulnCheck KEV matches | 5 | **4** |
| Otherwise, highest direct candidate FIRST EPSS probability ≥ 50% | 3 | **3** |
| Otherwise, highest direct candidate FIRST EPSS probability ≥ 10% | 1 | **1** |
| No qualifying direct candidate intelligence | 0 | **0** |

These rules are **exclusive**: EASE selects the first qualifying tier, rather than adding all matches. The final `min(4, K)` cap ensures that speculative CVE intelligence cannot cross a 100-point exposure-evidence tier. A shared-IP CVE correlation is not automatically a direct match for another virtual host. **CISA KEV inclusion indicates known exploitation of a vulnerability, not that the assessed asset is vulnerable.** FIRST EPSS is a forecast, not a validation test.

**Compensating-context adjustments `C` and `H`**

| Adjustment | Points | Eligibility and limits |
|---|---:|---|
| `C`: Cloudflare HTTP path | −2 | At least one observed HTTP response confirms Cloudflare traversal, all *observed* HTTP responses are consistent with Cloudflare, and the group has **no reachable non-web port**. Inconclusive HTTP requests do not themselves cancel confirmed evidence. |
| `H`: Managed web-platform attribution | −2 | At least one observed response has strong/high-confidence managed-platform attribution (e.g. managed WordPress); group has **no reachable non-web port**. Other HTTP ports need not repeat the same fingerprint. Generic cloud ownership alone does not qualify. |
| Combined maximum | **−4** | Applied only to eligible web-only groups. Never discounts reachable SSH, FTP, RDP, database, or other non-web ports at group level. |

Cloudflare traversal **does not prove** WAF enforcement, Cloudflare Access, origin isolation, or protection of non-HTTP ports. Provider-managed hosting **does not prove** that a particular WordPress plugin, custom application, runtime, or CVE is patched. Both are small *triage adjustments*, not vulnerability-severity reductions. The public HTTP check preserves hostname/Host and HTTPS SNI; it does not independently test direct-origin reachability.

**Worked examples (illustrative, not real scan findings)**

| Observations | Calculation | Priority |
|---|---|---:|
| Reachable TCP/3306 and TCP/22, no qualifying KEV/EPSS | `300 + 2×10 + 2×2` | **324** |
| Reachable HTTPS/443 only, confirmed Cloudflare, strongly attributed managed platform | `200 + 2×3 − 2 − 2` | **202** |
| Reachable SSH/22 with candidate CISA KEV, no verified applicable CVE | `300 + 2×7 + 2 + 4` | **320** |
| No TCP checks | `0` | **0 (unknown, not safe)** |

##### Applicability and evidence confidence

- **Confirmed:** Independently reproduced exposure or applicability supported by specific, reviewable evidence. The current optional CVE evidence classifier does **not** automatically produce `Confirmed` from operator-supplied flags.
- **Likely:** Prerequisites or reproduction are reported but require independent verification.
- **Inconclusive:** Insufficient evidence, failed checks, unknown patch state, or candidate-only CPE/CVE correlation.
- **NotApplicable:** Available evidence indicates an affected prerequisite is absent or a vendor fix is applied; validate the supplied evidence source.
- **Not detected:** A check did not identify the condition. This does not establish confirmed absence.

Optional `-ApplicabilityEvidenceCsv` expects `Asset,CVE,ProductPresent,VersionAffected,ConfigurationAffected,Reachable,VendorFixApplied,Reproduced,EvidenceReference`. The current classifier never turns a supplied `Reproduced=True` into independently confirmed exploitability. Optional `-EnrichCvesCsv` expects `Asset,CPE` and provides candidate enrichment, not a verified vulnerability inventory.

##### CSV outputs and coverage

EASE writes timestamped CSVs into `-OutputFolder` (the specific set depends on enabled stages and available evidence):

| Export prefix | Contents |
|---|---|
| `EASE-RankedAssets-*` | Complete ranked asset-group inventory and scoring fields; **not limited to Top 20**. |
| `EASE-RankingEvidence-*` | Compact per-group scoring and evidence explanation. |
| `EASE-ValidationCoverage-*` | Coverage and attempted/unattempted validation context. |
| `EASE-ValidationQueue-*` | Candidate checks and planned execution. |
| `EASE-TcpValidation-*` | TCP attempt status and endpoint evidence. |
| `EASE-DnsEvidence-*` | DNS resolution results. |
| `EASE-Endpoints-*` | Endpoint correlation and canonicalization. |
| `EASE-InfrastructureCorrelation-*` / `EASE-InfrastructureClusters-*` | Shared-IP relationships and hostname groups; not proof of shared application ownership. |
| `EASE-ServiceBanners-*` | Passive service/version observations. |
| `EASE-HttpEvidence-*` | HTTP status, Cloudflare response indicators, provider/managed-platform attribution, and uncertainty. |
| `EASE-CveCandidates-*` / `EASE-VulnerabilityApplicability-*` | Candidate CVE and applicability dispositions when available. |
| `EASE-Errors-*` / `EASE-LastFailure.csv` | Error and unexpected-failure diagnostics when applicable. |
| `*-Checkpoint-*` | Stage 1 DNS/TCP/banner checkpoint files saved before vulnerability enrichment. |

For a Top 20 view, sort `EASE-RankedAssets-*` by numeric `Rank` and export the first 20 rows. **This is a downstream view of the complete ranking, not a scan limit.** Different hostnames on shared IPs can occupy separate ranks; correlate infrastructure and preserve virtual-host/application differences before merging with another tool's Top 20.

##### Limitations and safe interpretation

- **TCP success proves connection reachability at test time, not protocol authentication, exploitable vulnerability, or organizational ownership.** No UDP testing is performed.
- Web coverage adds 80/443 only for eligible hostnames without mapped service candidates; it is not universal web-port coverage for every host.
- Passive banners and upstream versions may be misleading, particularly where vendor backports or managed platforms are involved.
- NVD CPE/CVE, KEV, and EPSS are **candidate intelligence** until affected versions, configuration, prerequisites, reachability, and impact are verified.
- The input `Risk Score`, `Importance`, and source tags are context, not EASE's computed risk. Business impact is not independently established.
- A low score caused by missing checks is **not evidence of safety**. Coverage gaps and inconclusive checks must remain visible.
- EASE does not validate Cloudflare WAF enforcement, direct-origin bypass, anonymous FTP authentication, administrative login behavior, or application-layer exploitation. Use specialized authorized validation tools for those questions.
- Some endpoints may resolve to shared CDNs, shared hosting, or private IPs. Shared addresses are correlation leads, not proof of identical applications or operational ownership.
- Run active TCP/HTTP validation only within approved scope and with suitable rate limits and SOC coordination. Keep output inventories and evidence out of public Git repositories.

### `Invoke-CveRiskAssessment.ps1`

Performs read-only, bulk CVE intelligence enrichment and asset-specific contextual risk scoring. The preferred workflow uses **one CSV input file** with CVE identifiers, asset names, and exposure classifications. The script retrieves CISA KEV, VulnCheck KEV, FIRST EPSS scores, and NVD CVSS/description evidence, then exports CSV, JSON, Excel, and feed-manifest artifacts.

The tool separates:
- **CVSS:** technical severity, not an asset-specific risk score.
- **EPSS:** predicted exploitation probability and percentile, not proof of exploitation against an asset.
- **CISA KEV and VulnCheck KEV:** reported exploitation intelligence, not proof that a particular asset is affected.
- **AssetExposure:** operator-supplied network exposure used in the contextual score.
- **Applicability:** evidence of affected component, version, reachability, and prerequisites, when optionally supplied.
- **ContextualRiskScore and ContextualPriority:** explainable relative prioritization, not calibrated probabilities.

#### Input: one CSV file (recommended)

Use the companion file [`generic/CveRiskAssessment-Example-Assets.csv`](generic/CveRiskAssessment-Example-Assets.csv). Only these three columns are required:

| CVE | Asset | AssetExposure |
|---|---|---|
| CVE-2026-142748 | IIS-PUBLIC-01 | Internet |
| CVE-2026-142748 | IIS-INTERNAL-01 | VPNRestricted |

- `CVE`: identifier to enrich; repeated CVEs are fetched once but each valid asset row is assessed separately.
- `Asset`: an operator-defined identifier or label. The name **does not** determine the exposure or scoring.
- `AssetExposure`: one of the enumerated values below; **this** column controls the exposure contribution.
- Rows beginning with `#` in the `CVE` column are explanatory comments and are ignored. The example CSV includes an exposure-value legend using these rows.
- Additional columns such as `AffectedVersion`, `Reachability`, `ExploitPrerequisites`, `ComponentPresence`, `CompensatingControls`, `BusinessCriticality`, `Evidence`, and `EvidenceSource` are optional. Missing evidence remains `Unknown`; the tool does not fabricate applicability.

**Allowed `AssetExposure` values:**

| Value | Relative score contribution | Meaning |
|---|---:|---|
| `Internet` | +6 | Operator identifies a public Internet path. |
| `VPNRestricted` | +3 | Operator identifies a VPN-restricted path. |
| `Internal` | +2 | Operator identifies internal-network exposure. |
| `Isolated` | +0 | Operator identifies an isolated or segmented environment. |
| `Unknown` | +0 | Exposure has not been established; **not evidence of safety**. |

The `#` help rows in the CSV are **documentation only**. Changing `# VPNRestricted` from `+3` to `+2` does not change the script's hardcoded scoring weights. VPN/SSO labels do not prove that a vulnerable pre-authentication path is blocked.

#### Usage

Run from the repository's `generic` directory:

```powershell
Set-Location '.\generic'

.\Invoke-CveRiskAssessment.ps1 `
    -ContextCsvPath '.\CveRiskAssessment-Example-Assets.csv' `
    -OutputDirectory '.\NemesIIS-Comparison' `
    -ForceFeedRefresh
```

`-ForceFeedRefresh` forces fresh KEV and EPSS downloads instead of using cached copies. The output directory is operator-selected; reports are timestamped inside it.

**Legacy intelligence-only mode:** A plain-text CVE list remains supported without an asset CSV. Use *either* `-CveListPath` or `-ContextCsvPath`, not both.

```powershell
.\Invoke-CveRiskAssessment.ps1 `
    -CveListPath '.\cves.txt'
```

Blank and `#` comment lines in the TXT list are ignored; valid CVEs are deduplicated. TXT-only mode also generates an asset-context CSV template for later use.

#### Console output and scoring

The startup banner explains the required CSV columns and all five `AssetExposure` values. The final summary shows each CVE/asset combination, exposure, `ContextualRiskScore` as `value/22`, and applicability. For the supplied NemesIIS example, the previously validated scores were:

| Asset | AssetExposure | ContextualRiskScore | Applicability |
|---|---|---|---|
| IIS-PUBLIC-01 | Internet | **16/22** | Inconclusive |
| IIS-INTERNAL-01 | VPNRestricted | **13/22** | Inconclusive |

These are illustrative results for the sample inputs and point-in-time threat intelligence, not guarantees of future feed values. **22 is the maximum positive score under the default weights**, not a 100% risk probability. Strong compensating controls can subtract points; the score can differ across assets while the final priority remains the same. The exported `RiskScoreFactors` explains the score contributions.

#### Data sources and caching

The script:
- Loads CISA KEV, VulnCheck KEV, and FIRST EPSS through the shared module.
- Retrieves NVD CVE records, descriptions, publication/status fields, and available CVSS metrics unless NVD is skipped.
- Caches KEV and EPSS feeds in the current user's local application-data directory for 24 hours by default.
- Writes a feed manifest with source URLs, timestamps, counts, feed hashes, input-file hash status, and NVD usage. If an input CSV is exclusively locked, hashing is retried and may be recorded as unavailable without inventing a digest.

If available, supply the NVD API key through the `NVD_API_KEY` environment variable, not in the script or repository.

#### Outputs

The selected output directory contains timestamped artifacts:
- Detailed assessment CSV, including one record per valid CVE/asset input row.
- Matching JSON evidence.
- Formatted Excel workbook (ImportExcel).
- Feed-manifest JSON with collection and integrity metadata.
- Invalid-input and collection-error CSV files when applicable.
- An asset-context template when TXT-only mode is used.

`ContextualRiskScore` is numeric for automation; `ContextualRiskScoreDisplay` shows `value/22`, and `ContextualRiskScoreMaximum` records the denominator. Other fields include `AssetExposure`, `ExposureTier`, `ExposureRationale`, `RiskScoreFactors`, `ApplicabilityDisposition`, and `ContextualPriority`.

### `Test-GitHubRepositorySecurity.ps1`

`Test-GitHubRepositorySecurity.ps1` performs a read-only assessment of security controls configured for one or more GitHub repositories. It uses the authenticated GitHub CLI session to collect repository and default-branch evidence, then reports whether key GitHub security capabilities are enabled, unavailable, or require additional validation.

#### What the tool checks

- Repository visibility and default-branch context.
- Branch protection and repository rulesets governing the default branch.
- GitHub code-scanning configuration and available analysis evidence.
- Dependabot security-alert availability and configuration evidence.
- Secret-scanning and push-protection availability where exposed by the GitHub API and current token permissions.
- Collection limitations caused by repository plan, feature availability, API responses, or insufficient scoped access.

The tool treats missing API evidence conservatively. A control is not reported as absent merely because the authenticated account cannot read the corresponding endpoint. Review results together with the permission and collection-status evidence shown in the report.

#### Prerequisites

- PowerShell 7 is recommended.
- GitHub CLI (`gh`) must be installed.
- `gh auth status` must show an authenticated account with access to the repositories being assessed.
- The authenticated token must have sufficient repository and security-event visibility for the controls being queried.

#### Usage

Run from the generic directory and provide one or more repositories in `owner/name` format:

```powershell
Set-Location '.\generic'
.\Test-GitHubRepositorySecurity.ps1 `
    -Repository 'owner/first-repository', 'owner/second-repository'
```

### `Invoke-PythonRepositorySecurityScan.ps1`

`Invoke-PythonRepositorySecurityScan.ps1` orchestrates a repeatable local security scan of an already-cloned Python repository and consolidates the available scanner results into a practical review workflow. It reduces setup and reporting friction while preserving the evidence and limitations of each underlying scanner.

#### What the tool does

- Accepts the local path of a cloned Python repository.
- Validates the local Python scanning environment before starting the assessment.
- Runs the configured dependency and static-analysis scanners against the repository.
- Continues through individual scanner failures where practical so that one unavailable tool does not discard all other results.
- Collects scanner output and produces a consolidated report for technical review and evidence sharing.
- Keeps scanner findings separate from the final pass/fail rationale so that unverified findings are not automatically treated as confirmed vulnerabilities.

The workflow can use Bandit, pip-audit, Semgrep, and Trivy when those tools are installed and available in the configured environment. Each scanner provides different coverage, so dependency findings, source-code patterns, secrets, and repository or filesystem issues must be interpreted according to the tool that produced them.

#### Prerequisites

- The target repository must already be cloned locally.
- PowerShell 7 is recommended.
- Python and the repository-scanning virtual environment must be available as described in `Invoke-PythonRepositorySecurityScan-README-v1.1.1.txt`.
- Scanner availability and authentication requirements vary by tool. Review warnings when a scanner is skipped, unavailable, or returns incomplete results.

#### Usage

Run from the generic directory and point the script to the cloned repository:

```powershell
Set-Location '.\generic'
.\Invoke-PythonRepositorySecurityScan.ps1 `
    -RepositoryPath 'C:\Path\To\ClonedRepository'
```

Review the script's comment-based help for its complete current parameter set:

```powershell
Get-Help .\Invoke-PythonRepositorySecurityScan.ps1 -Full
```

### `WP-CVE-Validator.ps1`

**Common name:** WordPress / PHP CVE Validator (including PHP-FPM)

**Required companion module:** [`AssetAttributionEngine.psm1`](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/AssetAttributionEngine.psm1) (same `generic/` directory).

**VulnCheck KEV setup:** For VulnCheck KEV enrichment through the shared `generic/AssetAttributionEngine.psm1`, set the API token in the current PowerShell session before running this validator. Never commit a real token.

```powershell
$env:VULNCHECK_API_TOKEN = 'vulncheck_xxx'
```

Read-only WordPress Core, plugin, and PHP CVE assessment with current CVSS/KEV/EPSS enrichment, Cloudflare public-path checks, and shared DNS/hosting/management attribution. Version and exposure evidence are not automatic proof of exploitability.

#### CVE coverage

**WordPress Core**
- **CVE-2017-5487**: WordPress REST API user enumeration. CVSS: see current NVD/CVE evidence.
- **CVE-2026-119977**: WordPress upgrade-window installer exposure / RCE eligibility. CVSS: see current NVD/CVE evidence.
- **CVE-2026-60137**: WP_Query author exclusion SQL injection. CVSS: see current NVD/CVE evidence.
- **CVE-2026-63030**: REST batch-route confusion. CVSS: see current NVD/CVE evidence.
- **CVE-2026-65640**: Imagick/Ghostscript upload-related RCE. CVSS: see current NVD/CVE evidence.
- **CVE-2026-87902**: Page-template path traversal / local file inclusion. CVSS: see current NVD/CVE evidence.

**WordPress plugins**
- **CVE-2026-1492**: User Registration plugin privilege escalation. CVSS: see current NVD/CVE evidence.
- **CVE-2026-19949**: All-in-One WP Migration vulnerability. CVSS: see current NVD/CVE evidence.
- **CVE-2026-23550**: Modular Connector unauthenticated privilege escalation. CVSS: see current NVD/CVE evidence.
- **CVE-2026-78006**: The Events Calendar vulnerability. CVSS: see current NVD/CVE evidence.
- **CVE-2026-83627**: Hummingbird Performance vulnerability. CVSS: see current NVD/CVE evidence.
- **CVE-2026-85097**: Bricksforge arbitrary file upload / RCE. CVSS: see current NVD/CVE evidence.
- **CVE-2026-8809**: Advanced Custom Fields: Extended privilege escalation. CVSS: see current NVD/CVE evidence.
- **CVE-2026-114432**: Contact Form 7 arbitrary file upload. CVSS: see current NVD/CVE evidence.
- **CVE-2026-118130**: Gravity Forms <= 3.2.2 arbitrary file upload / conditional RCE; fixed in 3.2.3. CVSS 8.1.

**Dolibarr ERP/CRM (application-specific; separate from PHP runtime)**

- **CVE-2026-156008:** Dolibarr Website module code injection through 24.0.4. Passive public product/version correlation only; authenticated website-write permission and custom PHP execution require authoritative validation. CVSS: see current NVD/CVE evidence.

**PHP runtime**
- **CVE-2026-109618**: PHP out-of-memory corruption / possible RCE. CVSS: see current NVD/CVE evidence.
- **CVE-2026-109619**: PHP stale request-owned state / possible RCE. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129289**: PHP-FPM FastCGI connection-reuse request smuggling. CVSS: see current NVD/CVE evidence.
- **CVE-2026-115560**: Session serializer mismatch / unsafe deserialization. CVSS: see current NVD/CVE evidence.
- **CVE-2026-126714**: Partial session-file overwrite race. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129496**: Timezone-cache use-after-free. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129481**: Interrupted session-shutdown use-after-free. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129474**: PHP 8.5 magic-method backtrace use-after-free. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129182**: PHP 8.5 fatal-error backtrace use-after-free. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129291**: PHP-FPM epoll use-after-free. CVSS: see current NVD/CVE evidence.
- **CVE-2026-127960**: Folded HTTP response-header denial of service. CVSS: see current NVD/CVE evidence.
- **CVE-2026-128064**: Mixed-case HTTPS/FTPS stream scheme downgrade. CVSS: see current NVD/CVE evidence.
- **CVE-2026-128090**: PHAR OpenSSL signature algorithm downgrade. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129538**: PHP-CGI PATH_INFO out-of-bounds access. CVSS: see current NVD/CVE evidence.
- **CVE-2026-15353**: SOAP malformed array-dimension information disclosure. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129506**: SOAP/XML DTD entity-reference use-after-free. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129501**: PHP 8.4 DOM serialization double-free. CVSS: see current NVD/CVE evidence.
- **CVE-2026-129292**: PHP-FPM status-page cross-site scripting. CVSS: see current NVD/CVE evidence.

- **CVE-2024-8928**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2025-2636**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-128988**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-150185**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-150387**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-150630**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-150690**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-150691**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-150728**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-150739**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-151055**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-151056**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-151070**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-151083**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-151112**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.
- **CVE-2026-151113**: Additional PHP or WordPress vulnerability assessment; see the script catalog for affected versions and prerequisites.

**Additional baseline:** `WP-CORE-2026-10-28` checks the WordPress security backport baseline (not a CVE).

#### Usage

```powershell
.\WP-CVE-Validator.ps1 -DomainListPath '.\wordpress-domains.txt'
```

**Highlights:** safe public behavioral checks, plugin/PHP prerequisite evidence, CVSS/CISA KEV/VulnCheck KEV/EPSS, Cloudflare traversal, and shared provider attribution. Results are exported to CSV/JSON. Check current CVSS in the output; no fixed score is asserted here where the source is not verified.

#### SSH-CVE-Validator.ps1

**Common name:** OpenSSH / Terrapin / regreSSHion Validator

**Required companion module:** [`AssetAttributionEngine.psm1`](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/AssetAttributionEngine.psm1) (same `generic/` directory).

**VulnCheck KEV setup:** For VulnCheck KEV enrichment through the shared `generic/AssetAttributionEngine.psm1`, set the API token in the current PowerShell session before running this validator. Never commit a real token.

```powershell
$env:VULNCHECK_API_TOKEN = 'vulncheck_xxx'
```

Read-only SSH banner and optional Nmap algorithm/authentication assessment, with CVSS/KEV/EPSS enrichment and shared DNS/provider attribution. Cloudflare HTTP/WAF traversal is **not** tested over SSH.

#### CVE coverage

- **CVE-2023-48795 (Terrapin):** SSH handshake prefix truncation / downgrade; CVSS 5.9.
- **CVE-2024-6387 (regreSSHion):** OpenSSH `sshd` signal-handler race / potential RCE; CVSS 8.1.
- **CVE-2025-26466:** OpenSSH host-key verification bypass under relevant client configuration; CVSS: see current NVD evidence.
- **CVE-2026-123158:** OpenSSH password-authentication bypass prerequisites on affected musl/PAM configurations; CVSS: see current NVD evidence.
- **CVE-2026-60000:** OpenSSH GSSAPI-related affected-version/configuration assessment; CVSS: see current NVD evidence.

#### Usage

```powershell
.\SSH-CVE-Validator.ps1 -InputPath '.\ssh-targets.txt'
```

**Highlights:** endpoint deduplication, Nmap SSH algorithms and authentication-method checks, KEV/EPSS, and shared provider attribution. Banner/version matches are not proof of an unpatched server.

#### NGINX-CVE-Validator.ps1

**Common name:** NGINX / OpenResty HTTP/2 and HTTP/3 CVE Validator

**Required companion module:** [`AssetAttributionEngine.psm1`](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/AssetAttributionEngine.psm1) (same `generic/` directory).

**VulnCheck KEV setup:** For VulnCheck KEV enrichment through the shared `generic/AssetAttributionEngine.psm1`, set the API token in the current PowerShell session before running this validator. Never commit a real token.

```powershell
$env:VULNCHECK_API_TOKEN = 'vulncheck_xxx'
```

Read-only NGINX/OpenResty protocol and CVE assessment, with Cloudflare public-path checks, shared provider/management attribution, and CSV/JSON evidence.

#### CVE coverage

- **CVE-2026-123007:** NGINX HTTP/2 affected-version and protocol prerequisite assessment; CVSS: see current NVD evidence.
- **CVE-2026-123633:** NGINX HTTP/2 upstream-proxy/connection-resource prerequisite assessment; CVSS: see current NVD evidence.
- **CVE-2026-121810:** NGINX HTTP/3/QUIC affected-version and protocol prerequisite assessment; CVSS: see current NVD evidence.
- **CVE-2026-113425:** NGINX mail-proxy `auth_http` use-after-free; requires mail proxying with `proxy on` and `auth_http`. Public HTTP checks cannot confirm the mail-proxy prerequisites. CVSS: see current NVD/CVE evidence.
- **CVE-2026-123634:** NGINX proxy resolver / mirror / SSI subrequest configuration prerequisite assessment; CVSS: see current NVD evidence.

#### Usage

```powershell
.\NGINX-CVE-Validator.ps1 -InputPath '.\nginx-targets.txt' -IncludeHttpFallback -ShowAliases
```

**Highlights:** HTTP protocol evidence, alias deduplication, Cloudflare traversal and shared hosting/management attribution. Public fingerprints cannot prove patch status or exploitability.

#### AssetAttributionEngine.psm1

**Common name:** Shared Infrastructure Attribution Engine


**Shared module used by the validators and attribution tools:**
- `IIS-CVE-Validator.ps1`
- `NGINX-CVE-Validator.ps1`
- `SSH-CVE-Validator.ps1`
- `WP-CVE-Validator.ps1`

Provides shared DNS/CNAME, authoritative nameserver, reverse-DNS, provider-IP-range, HTTP-response, Cloudflare-path, Azure-platform and managed-hosting attribution. Separates **network provider**, **management ownership**, **patch responsibility**, and **Cloudflare traversal**; none is inferred from a DNS or cloud IP match alone.

Keep this module alongside the tools that import it, including VerifyCF.ps1 and Invoke-CveRiskAssessment.ps1. Future module improvements retain the filename `AssetAttributionEngine.psm1` while incrementing the internal version.

#### IIS-CVE-Validator.ps1

**Common name:** IIS / HTTP.sys / NemesIIS Validator

**Required companion module:** [`AssetAttributionEngine.psm1`](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/AssetAttributionEngine.psm1) (same `generic/` directory).

**VulnCheck KEV setup:** For VulnCheck KEV enrichment through the shared `generic/AssetAttributionEngine.psm1`, set the API token in the current PowerShell session before running this validator. Never commit a real token.

```powershell
$env:VULNCHECK_API_TOKEN = 'vulncheck_xxx'
```

Read-only IIS/HTTP.sys assessment with active, non-destructive HTTP/ASP.NET checks, CVSS/KEV/EPSS intelligence, Cloudflare public-path verification, and shared infrastructure attribution.

#### CVE coverage

- **CVE-2026-145705:** HTTP.sys / IIS protocol vulnerability assessment; CVSS 7.5.
- **CVE-2026-142748 (NemesIIS):** Classic ASP.NET/IIS vulnerability and prerequisite assessment; CVSS 9.8.
- **CVE-2026-105519:** IIS application access-restriction bypass, addressed by December 2026 Windows out-of-band updates; CVSS 8.1.

#### Usage

```powershell
.\IIS-CVE-Validator.ps1 -InputPath '.\iis-targets.txt' -IncludeHttpFallback -ShowAliases -ForceAttributionRefresh
```

**Highlights:** endpoint/alias deduplication, safe ASP.NET probes, Windows build/KB correlation when host evidence is supplied, KEV/EPSS, Cloudflare-path checks and shared attribution. Remote IIS detection does not establish a vulnerable build or confirmed bypass.

#### VerifyCF.ps1

Read-only, TXT-driven verification of whether public HTTP responses show Cloudflare proxy traversal. The tool reports DNS/nameserver association separately, flags DNS-only candidates, and uses colorful per-host progress with timestamped CSV/JSON exports.

##### Key checks
- **Cloudflare HTTP traversal:** checks `Server: cloudflare`, `CF-Ray`, `CF-Cache-Status`, `CF-Mitigated`, and Cloudflare cookies.
- **DNS evidence:** collects resolved addresses and nameservers without treating Cloudflare DNS as proof of proxying.
- **Clear dispositions:** confirmed traversal, HTTP proxy not observed, DNS-only candidate, inconclusive, or not applicable to generic web testing.
- **Service endpoints:** skips generic homepage testing of `msoid.*` and `enterpriseenrollment.*` by default; use `-IncludeServiceEndpoints` to include them.
- **Safety:** no redirect following, direct-origin probing, or WAF attack payloads. WAF enforcement and direct-origin reachability remain unverified.

##### Usage

Input TXT: one hostname or URL per line, with blank lines and comments allowed.

```powershell
Set-Location '.\generic'
.\VerifyCF.ps1 -InputFile '.\targets.txt'
```

Optional HTTP fallback and longer timeouts:

```powershell
.\VerifyCF.ps1 -InputFile '.\targets.txt' -IncludeHttpFallback -TimeoutSeconds 20 -DelayMilliseconds 250
```

**Output:** `VerifyCF-Results-YYYYMMDD-HHMMSS.csv` and `.json` in the selected output directory. A missing Cloudflare HTTP indicator does not prove WAF absence or that every path bypasses Cloudflare.

#### Test-WebTlsPolicy.ps1

**Requires:** PowerShell 7+ and Nmap (`ssl-enum-ciphers`); optional companion module [AssetAttributionEngine.psm1](https://github.com/rolling-code/PowerShell-Scripts/blob/main/generic/AssetAttributionEngine.psm1) in the same directory.

Assesses HTTPS endpoints for supported TLS versions, accepted TLS 1.2 cipher suites, and the presented certificate's hostname match, trust, and expiration. Also records Cloudflare public-path indicators and hosting attribution separately to help route remediation. Hosting attribution does **not** affect TLS or certificate results.

- **TLS policy:** Fails legacy TLS below 1.2 and flags TLS 1.2 suites outside the script's strict ECDHE/AEAD allowlist; TLS 1.3 is required by this baseline. A cipher-policy failure is not necessarily an exploitable vulnerability or a Qualys SSL Labs grade.
- **Certificate evidence:** Reports subject, issuer, expiration, signature and public-key information, hostname match, and chain trust.
- **Results:** Colorful per-host progress, specific reasons, and timestamped CSV/JSON exports. Incomplete scans remain inconclusive; wildcard certificate patterns are skipped.

##### Usage

Input CSV requires `Hostname`; optional columns include `Port`, `Testable`, `Source`, and `Notes`.

```powershell
Set-Location '.\generic'
.\Test-WebTlsPolicy.ps1 -InputFile '.\tls-hosts.csv' -OutputDirectory '.\TLSAssessment'
```

Check a single hostname:

```powershell
.\Test-WebTlsPolicy.ps1 -Hostname 'example.org' -Port 443
```

**Output:** `WebTlsPolicy-Results-YYYYMMDD-HHMMSS.csv` and `.json`. The tool performs multiple TLS handshakes per target; use it only within an authorized assessment scope. It does not validate origin-server TLS behind a proxy, WAF enforcement, or post-quantum key exchange.
