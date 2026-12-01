<#
.SYNOPSIS
    Identifies stale enabled accounts in Microsoft Entra ID based on sign-in activity.
.DESCRIPTION
    Queries Microsoft Graph user signInActivity telemetry to flag enabled member or guest
    identities exceeding a configurable inactivity threshold (default: 90 days) or lacking
    any recorded sign-in prior to the cutoff window.
.NOTES
    Required Graph Scopes : User.Read.All, AuditLog.Read.All
    Licensing Requirement : Microsoft Entra ID P1 or P2 (required for signInActivity)
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(1, 3650)]
    [int]$InactiveDays = 90,

    [ValidateSet('All', 'Member', 'Guest')]
    [string]$UserType = 'All',

    [string]$OutputPath = ".\output\Entra-StaleAccounts-$(Get-Date -Format 'yyyyMMdd').csv"
)

$ErrorActionPreference = 'Stop'
$RequiredScopes = @('User.Read.All', 'AuditLog.Read.All')

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Users)) {
    throw "Missing module: Microsoft.Graph.Users. Install with: Install-Module Microsoft.Graph.Users -Scope CurrentUser"
}

$cutoffDate = (Get-Date).ToUniversalTime().AddDays(-$InactiveDays)

if ($PSCmdlet.ShouldProcess("Microsoft Graph ($($RequiredScopes -join ', '))", "Query enabled users inactive since $($cutoffDate.ToString('yyyy-MM-dd'))")) {
    Connect-MgGraph -Scopes $RequiredScopes -NoWelcome

    $properties = @(
        'Id',
        'DisplayName',
        'UserPrincipalName',
        'UserType',
        'AccountEnabled',
        'CreatedDateTime',
        'Department',
        'SignInActivity'
    )

    $filter = "accountEnabled eq true"
    if ($UserType -ne 'All') {
        $filter += " and userType eq '$UserType'"
    }

    $users = Get-MgUser -Filter $filter -Property $properties -All

    $staleAccounts = foreach ($u in $users) {
        $lastInteractive    = $u.SignInActivity.LastSignInDateTime
        $lastNonInteractive = $u.SignInActivity.LastNonInteractiveSignInDateTime

        $latestActivity = @($lastInteractive, $lastNonInteractive) |
            Where-Object { $null -ne $_ } |
            Sort-Object -Descending |
            Select-Object -First 1

        $isStale = $false
        $reason  = ''

        if ($null -eq $latestActivity) {
            if ($u.CreatedDateTime -lt $cutoffDate) {
                $isStale = $true
                $reason  = "NeverSignedIn_CreatedOver${InactiveDays}d"
            }
        }
        elseif ($latestActivity -lt $cutoffDate) {
            $isStale = $true
            $reason  = "InactiveOver${InactiveDays}d"
        }

        if ($isStale) {
            [PSCustomObject]@{
                UserPrincipalName       = $u.UserPrincipalName
                DisplayName             = $u.DisplayName
                UserType                = $u.UserType
                Department              = $u.Department
                CreatedDateTime         = $u.CreatedDateTime
                LastInteractiveSignIn   = $lastInteractive
                LastNonInteractiveSignIn= $lastNonInteractive
                DaysSinceLastActivity   = if ($latestActivity) { [math]::Round(((Get-Date).ToUniversalTime() - $latestActivity).TotalDays, 0) } else { 'Never' }
                Finding                 = $reason
            }
        }
    }

    $parentDir = Split-Path -Path $OutputPath -Parent
    if ($parentDir -and -not (Test-Path -Path $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    $staleAccounts | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Output "Flagged $($staleAccounts.Count) stale enabled accounts (> $InactiveDays days) -> $OutputPath"
}
