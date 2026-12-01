<#
.SYNOPSIS
    Exports Microsoft Entra Conditional Access policies to JSON and CSV for governance review.
.DESCRIPTION
    Connects to Microsoft Graph using least-privilege read scopes and exports a point-in-time
    baseline of all Conditional Access policies, including report-only and disabled policies.
.NOTES
    Required Graph Scopes : Policy.Read.All, Directory.Read.All
    Licensing Requirement : Microsoft Entra ID P1 or P2
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$OutputDirectory = ".\output",
    [switch]$IncludeDisabledOnly
)

$ErrorActionPreference = 'Stop'
$RequiredScopes = @('Policy.Read.All', 'Directory.Read.All')

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Identity.SignIns)) {
    throw "Missing module: Microsoft.Graph.Identity.SignIns. Install with: Install-Module Microsoft.Graph.Identity.SignIns -Scope CurrentUser"
}

if ($PSCmdlet.ShouldProcess("Microsoft Graph ($($RequiredScopes -join ', '))", "Connect-MgGraph and query Conditional Access policies")) {
    Connect-MgGraph -Scopes $RequiredScopes -NoWelcome

    if (-not (Test-Path -Path $OutputDirectory)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    }

    $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $policies = Get-MgIdentityConditionalAccessPolicy -All

    if ($IncludeDisabledOnly) {
        $policies = $policies | Where-Object { $_.State -eq 'disabled' }
    }

    $report = foreach ($p in $policies) {
        [PSCustomObject]@{
            DisplayName         = $p.DisplayName
            State               = $p.State
            Id                  = $p.Id
            CreatedDateTime     = $p.CreatedDateTime
            ModifiedDateTime    = $p.ModifiedDateTime
            IncludeUsers        = ($p.Conditions.Users.IncludeUsers -join ';')
            ExcludeUsers        = ($p.Conditions.Users.ExcludeUsers -join ';')
            IncludeGroups       = ($p.Conditions.Users.IncludeGroups -join ';')
            ExcludeGroups       = ($p.Conditions.Users.ExcludeGroups -join ';')
            IncludeApplications = ($p.Conditions.Applications.IncludeApplications -join ';')
            ClientAppTypes      = ($p.Conditions.ClientAppTypes -join ';')
            GrantOperator       = $p.GrantControls.Operator
            BuiltInControls     = ($p.GrantControls.BuiltInControls -join ';')
            SignInFrequency     = if ($p.SessionControls.SignInFrequency.IsEnabled) {
                                      "$($p.SessionControls.SignInFrequency.Value) $($p.SessionControls.SignInFrequency.Type)"
                                  } else { 'NotConfigured' }
        }
    }

    $csvPath  = Join-Path $OutputDirectory "CA-Baseline-$timestamp.csv"
    $jsonPath = Join-Path $OutputDirectory "CA-Baseline-$timestamp.json"

    $report   | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
    $policies | ConvertTo-Json -Depth 10 | Out-File -FilePath $jsonPath -Encoding UTF8

    Write-Output "Exported $($report.Count) Conditional Access policies:"
    Write-Output "  CSV : $csvPath"
    Write-Output "  JSON: $jsonPath"
}
