# Adds 192.168.1.253 for the capstone's legacy CMS, and locks it to Kali like week 3's IPs.
# Run in PowerShell as Administrator, after week 2's firewall.ps1 and week 3's firewall-week3.ps1:
#   powershell -ExecutionPolicy Bypass -File .\add-capstone-ip.ps1           # add
#   powershell -ExecutionPolicy Bypass -File .\add-capstone-ip.ps1 -Remove   # undo
param([switch]$Remove)

$ErrorActionPreference = "Stop"
$MainIp = "192.168.1.250"
$Ip     = "192.168.1.253"
$Kali   = "192.168.1.249"
$Others = @("0.0.0.0-192.168.1.248", "192.168.1.250-255.255.255.255")
$Allow  = "SecLab week4 IP (Kali only)"
$Block  = "SecLab week4 IP (block others)"

$main = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $MainIp -ErrorAction SilentlyContinue
if (-not $main) { throw "No adapter has $MainIp. Is this the lab laptop?" }
$alias = $main.InterfaceAlias

if ($Remove) {
  Remove-NetIPAddress -IPAddress $Ip -Confirm:$false -ErrorAction SilentlyContinue
  Remove-NetFirewallRule -DisplayName $Allow -ErrorAction SilentlyContinue
  Remove-NetFirewallRule -DisplayName $Block -ErrorAction SilentlyContinue
  "Removed $Ip and its firewall rules (if they were there)"
  return
}

if ((Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4).Dhcp -eq "Enabled") {
  throw "$alias uses DHCP. Set $MainIp as a static address first."
}

# Firewall first, so the address is never open to the LAN, even for a moment
Remove-NetFirewallRule -DisplayName $Allow -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $Block -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $Allow -Direction Inbound -Protocol Any -LocalAddress $Ip `
  -RemoteAddress $Kali -Action Allow -Profile Private | Out-Null
New-NetFirewallRule -DisplayName $Block -Direction Inbound -Protocol Any -LocalAddress $Ip `
  -RemoteAddress $Others -Action Block -Profile Any | Out-Null
"Firewall: $Ip accepts Kali only"

if (Get-NetIPAddress -IPAddress $Ip -ErrorAction SilentlyContinue) { "$Ip is already on $alias"; return }
# Never take an address another device is using
if (Test-Connection -ComputerName $Ip -Count 2 -Quiet) { throw "$Ip answers ping: another device uses it. Not adding it." }
New-NetIPAddress -InterfaceAlias $alias -IPAddress $Ip -PrefixLength 24 -SkipAsSource $true | Out-Null
"Added $Ip to $alias"
