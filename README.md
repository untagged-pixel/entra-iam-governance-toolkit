# Entra ID & Access Governance PowerShell Toolkit

Lightweight, read-only Microsoft Graph PowerShell scripts for auditing Microsoft Entra ID Conditional Access baselines and stale user/guest identities. Built for repeatable access reviews, drift detection, and least-privilege identity governance.

## Prerequisites
- **PowerShell:** 7.2+ (or Windows PowerShell 5.1)
- **Modules:** `Microsoft.Graph.Identity.SignIns`, `Microsoft.Graph.Users`
- **Licensing:** Microsoft Entra ID P1 or P2 (required for Conditional Access policy reads and `signInActivity` telemetry)
- **Permissions (Least-Privilege Read-Only):**
  - `Policy.Read.All`
  - `Directory.Read.All`
  - `User.Read.All`
  - `AuditLog.Read.All`

## Scripts

### 1. `Export-ConditionalAccessBaseline.ps1`
Exports all Conditional Access policies (enabled, report-only, and disabled) into timestamped CSV and JSON files for change-control baselining and break-glass exclusion verification.

.\Export-ConditionalAccessBaseline.ps1 -WhatIf
.\Export-ConditionalAccessBaseline.ps1 -OutputDirectory .\audit-exports

### 2. `Get-EntraStaleAccounts.ps1`
Evaluates both `LastSignInDateTime` and `LastNonInteractiveSignInDateTime` across enabled Member and Guest accounts to avoid false positives on service/background-token identities.

.\Get-EntraStaleAccounts.ps1 -InactiveDays 90
.\Get-EntraStaleAccounts.ps1 -InactiveDays 60 -UserType Guest

## Sample Outputs
Sanitized example exports are included under `/samples` (`sample-ca-baseline.csv` and `sample-stale-accounts.csv`).
