param(
    [Parameter(Mandatory=$true)][ValidateSet('Block','Unblock','Check')][string]$Operation,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RuleId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{12}$')][string]$ProjectPrefix,
    [Parameter(Mandatory=$true)][string]$RemoteIp
)
$ErrorActionPreference = 'Stop'
$address = $null
if (-not [System.Net.IPAddress]::TryParse($RemoteIp, [ref]$address)) { throw 'Invalid IP address' }
$canonical = $address.ToString()
$names = @("SentinelIDS-$ProjectPrefix-$RuleId-Inbound", "SentinelIDS-$ProjectPrefix-$RuleId-Outbound")
if ($Operation -eq 'Block') {
    $protected = @('127.0.0.1', '::1', '0.0.0.0', '::', '255.255.255.255')
    $protected += @(Get-NetIPAddress -ErrorAction Stop | Select-Object -ExpandProperty IPAddress)
    $protected += @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty NextHop)
    $protected += @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty NextHop)
    if ($canonical -in $protected) { throw 'Refusing to block a local interface or default gateway' }
    try {
        for ($i = 0; $i -lt 2; $i++) {
            $direction = if ($i -eq 0) { 'Inbound' } else { 'Outbound' }
            New-NetFirewallRule -Name $names[$i] -DisplayName $names[$i] -Group "SentinelIDS-$ProjectPrefix" `
                -Direction $direction -Action Block -RemoteAddress $canonical -Profile Any -Enabled True | Out-Null
        }
        foreach ($name in $names) {
            $rule = Get-NetFirewallRule -Name $name -ErrorAction Stop
            $filter = $rule | Get-NetFirewallAddressFilter
            if ($rule.Enabled -ne 'True' -or $rule.Action -ne 'Block' -or $canonical -notin $filter.RemoteAddress) {
                throw 'Firewall rule verification failed'
            }
        }
    } catch {
        foreach ($name in $names) { Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
        throw
    }
    @{ rules=$names; state='active'; ip=$canonical } | ConvertTo-Json -Compress
} elseif ($Operation -eq 'Unblock') {
    foreach ($name in $names) { Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop }
    foreach ($name in $names) {
        if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { throw 'Rule removal verification failed' }
    }
    @{ rules=$names; state='removed'; ip=$canonical } | ConvertTo-Json -Compress
} else {
    $active = @()
    foreach ($name in $names) { if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { $active += $name } }
    @{ rules=$active; state= $(if ($active.Count -eq 2) { 'active' } else { 'missing' }); ip=$canonical } | ConvertTo-Json -Compress
}
