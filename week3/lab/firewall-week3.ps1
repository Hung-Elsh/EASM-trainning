# Week 3 firewall: the lab IPs .251 and .252 accept traffic from Kali ONLY, on every port.
# Run AFTER week 2's firewall.ps1, in PowerShell as Administrator (from $HOME\seclab-week3):
#   powershell -ExecutionPolicy Bypass -File .\firewall-week3.ps1
#
# Week 2's rules protect a list of PORTS on every local address. These rules add a second layer
# for the new ADDRESSES: anything on .251 or .252, even a port not in week 2's list, is closed to
# everyone except Kali. .250 keeps week 2's port-based rules, because your other home devices
# still use real Windows services there (SMB and so on).
$Kali   = "192.168.1.249"
$LabIps = @("192.168.1.251", "192.168.1.252")
# Everyone except Kali (the lab IPs are IPv4 only, so no IPv6 ranges are needed here)
$Others = @("0.0.0.0-192.168.1.248", "192.168.1.250-255.255.255.255")

$Allow = "SecLab week3 IPs (Kali only)"
$Block = "SecLab week3 IPs (block others)"
Remove-NetFirewallRule -DisplayName $Allow -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $Block -ErrorAction SilentlyContinue

New-NetFirewallRule -DisplayName $Allow -Direction Inbound -Protocol Any -LocalAddress $LabIps `
  -RemoteAddress $Kali -Action Allow -Profile Private | Out-Null

# A block rule beats every allow rule (including Docker Desktop's allow-all rules), on every profile
New-NetFirewallRule -DisplayName $Block -Direction Inbound -Protocol Any -LocalAddress $LabIps `
  -RemoteAddress $Others -Action Block -Profile Any | Out-Null

"=== SecLab rules"
Get-NetFirewallRule -DisplayName "SecLab*" | ForEach-Object {
  $a = $_ | Get-NetFirewallAddressFilter; $p = $_ | Get-NetFirewallPortFilter
  "{0} | {1} {2} | profile {3} | local {4} | remote {5}" -f $_.DisplayName, $p.Protocol, $_.Action,
    $_.Profile, ($a.LocalAddress -join ","), ($a.RemoteAddress -join ",")
}
if (-not (Get-NetFirewallRule -DisplayName "SecLab targets (block others)" -ErrorAction SilentlyContinue)) {
  "WARNING: week 2's 'SecLab targets (block others)' rule is missing. Run week 2's firewall.ps1 first."
}

"=== Checks for 'not reachable from the internet'"
Get-NetFirewallProfile | ForEach-Object { "firewall {0}: enabled={1}" -f $_.Name, $_.Enabled }
Get-NetConnectionProfile | ForEach-Object { "network {0}: {1} (the Kali allow rules need Private)" -f $_.InterfaceAlias, $_.NetworkCategory }

# IPv6 has no NAT: a global IPv6 address can be reachable from the internet directly
$v6 = Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
  Where-Object { $_.IPAddress -notlike "fe80*" -and $_.IPAddress -ne "::1" -and $_.PrefixOrigin -ne "WellKnown" }
if ($v6) { $v6 | ForEach-Object { "global IPv6 {0} on {1}: week 2's block rules cover its lab ports over IPv6" -f $_.IPAddress, $_.InterfaceAlias } }
else { "no global IPv6 address" }

# Teredo tunnels IPv6 through NAT; rules with edge traversal can be reached through it
"teredo: " + ((netsh interface teredo show state | Select-String "State") -join " ")
Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow |
  Where-Object { $_.EdgeTraversalPolicy -ne "Block" -and $_.DisplayName -like "*Docker*" } |
  ForEach-Object { "Docker rule with edge traversal: {0} ({1})" -f $_.DisplayName, $_.EdgeTraversalPolicy }
