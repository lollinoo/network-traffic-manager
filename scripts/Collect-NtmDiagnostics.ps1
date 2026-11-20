#Requires -Version 5.1
<#
.SYNOPSIS
Collects read-only network diagnostics (SPEC 7.1) into a new folder for help desk / IT.

.DESCRIPTION
Runs the reference read-only commands of the Network Traffic Manager specification, each in its
own try/catch, and writes <name>.txt (and <name>.json for objects) plus manifest.json into
OutputPath. The script changes nothing on this machine: it only reads network state.
Find-NetRoute runs only when -ApprovedIp is given. Test-NetConnection (port 443) runs only when
-ApprovedHost is given; it is the only step that generates network traffic, and the target must
be approved by IT. The output is company data: handle and share it accordingly. The manifest
contains no user name and no computer name, and the local computer name that the network cmdlets
report is replaced by <COMPUTER> in every collected file.

Execution policy is not touched by this script: run as signed per org policy.

.PARAMETER OutputPath
Folder to create. The script refuses an existing folder that is not empty.

.PARAMETER ApprovedIp
Optional IT-approved destination IP address for Find-NetRoute.

.PARAMETER ApprovedHost
Optional IT-approved destination host name for Test-NetConnection on port 443.

.EXAMPLE
.\Collect-NtmDiagnostics.ps1 -OutputPath "$env:TEMP\ntm-diag"

.EXAMPLE
.\Collect-NtmDiagnostics.ps1 -OutputPath "$env:TEMP\ntm-diag" -ApprovedIp 10.20.30.40 -ApprovedHost intranet.example.test
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputPath,

    [ValidateScript({ $null -ne ($_ -as [System.Net.IPAddress]) })]
    [string]$ApprovedIp,

    [string]$ApprovedHost
)

Set-StrictMode -Version Latest

if (Test-Path -LiteralPath $OutputPath) {
    if (@(Get-ChildItem -LiteralPath $OutputPath -Force).Count -gt 0) {
        throw "OutputPath already exists and is not empty: refusing to overwrite."
    }
}
else {
    $null = New-Item -ItemType Directory -Path $OutputPath -ErrorAction Stop
}

# Json = $false for plain text output (route print).
$steps = [System.Collections.Generic.List[object]]::new()
$steps.Add(@{ Name = 'Get-NetAdapter'; Command = 'Get-NetAdapter -IncludeHidden'; Json = $true; Script = { Get-NetAdapter -IncludeHidden } })
$steps.Add(@{ Name = 'Get-NetIPConfiguration'; Command = 'Get-NetIPConfiguration -All'; Json = $true; Script = { Get-NetIPConfiguration -All } })
$steps.Add(@{ Name = 'Get-NetIPInterface'; Command = 'Get-NetIPInterface'; Json = $true; Script = { Get-NetIPInterface } })
$steps.Add(@{ Name = 'Get-NetRoute-IPv4'; Command = 'Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore'; Json = $true; Script = { Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore } })
$steps.Add(@{ Name = 'Get-NetRoute-IPv6'; Command = 'Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore'; Json = $true; Script = { Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore } })
$steps.Add(@{ Name = 'Get-DnsClientServerAddress'; Command = 'Get-DnsClientServerAddress'; Json = $true; Script = { Get-DnsClientServerAddress } })
$steps.Add(@{ Name = 'Get-DnsClientNrptPolicy'; Command = 'Get-DnsClientNrptPolicy -Effective'; Json = $true; Script = { Get-DnsClientNrptPolicy -Effective } })
$steps.Add(@{ Name = 'route-print'; Command = 'route print'; Json = $false; Script = { & "$env:SystemRoot\System32\ROUTE.EXE" print } })

if ($PSBoundParameters.ContainsKey('ApprovedIp')) {
    $steps.Add(@{ Name = 'Find-NetRoute'; Command = 'Find-NetRoute -RemoteIPAddress <ApprovedIp>'; Json = $true; Script = { Find-NetRoute -RemoteIPAddress $ApprovedIp } })
}
if ($PSBoundParameters.ContainsKey('ApprovedHost')) {
    $steps.Add(@{ Name = 'Test-NetConnection'; Command = 'Test-NetConnection -ComputerName <ApprovedHost> -Port 443'; Json = $true; Script = { Test-NetConnection -ComputerName $ApprovedHost -Port 443 } })
}

# The cmdlets report the local computer name (ServerName, SystemName, ComputerName). The short form (15 characters,
# the NetBIOS limit) is replaced too, in case the cmdlets truncate a longer name.
$machine = [System.Net.Dns]::GetHostName()
$namePattern = '(?i)' + [regex]::Escape($machine) + '|' + [regex]::Escape($machine.Substring(0, [Math]::Min(15, $machine.Length)))

$commands = [System.Collections.Generic.List[object]]::new()
foreach ($step in $steps) {
    $success = $false
    try {
        $ErrorActionPreference = 'Stop'
        $result = @(& $step.Script)
        $txtPath = Join-Path $OutputPath ($step.Name + '.txt')
        if ($step.Json) {
            $text = $result | Format-List * | Out-String -Width 4096
        }
        else {
            $text = $result | Out-String -Width 4096
        }
        [regex]::Replace([string]$text, $namePattern, '<COMPUTER>') | Out-File -LiteralPath $txtPath -Encoding utf8
        if ($step.Json) {
            [regex]::Replace((ConvertTo-Json -InputObject $result -Depth 4), $namePattern, '<COMPUTER>') | Out-File -LiteralPath (Join-Path $OutputPath ($step.Name + '.json')) -Encoding utf8
        }
        $success = $true
        Write-Verbose "Collected $($step.Name)."
    }
    catch {
        Write-Warning "Step '$($step.Name)' failed and was skipped."
    }
    finally {
        $ErrorActionPreference = 'Continue'
    }
    $commands.Add([ordered]@{ name = $step.Name; command = $step.Command; success = $success })
}

$isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$manifest = [ordered]@{
    timestampUtc      = [DateTime]::UtcNow.ToString('o')
    powerShellVersion = $PSVersionTable.PSVersion.ToString()
    elevated          = $isElevated
    context           = 'User'
    commands          = $commands.ToArray()
}
ConvertTo-Json -InputObject $manifest -Depth 4 | Out-File -LiteralPath (Join-Path $OutputPath 'manifest.json') -Encoding utf8
Write-Verbose "Diagnostics written to the output folder."
