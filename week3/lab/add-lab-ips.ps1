# Adds the week 3 lab IPs (192.168.1.251 and .252) to the adapter that holds 192.168.1.250.
# Run in PowerShell as Administrator:
#   powershell -ExecutionPolicy Bypass -File .\add-lab-ips.ps1           # add
#   powershell -ExecutionPolicy Bypass -File .\add-lab-ips.ps1 -Remove   # undo
param([switch]$Remove)

$ErrorActionPreference = "Stop"
$MainIp = "192.168.1.250"
$LabIps = @("192.168.1.251", "192.168.1.252")

# Find the adapter by its address, not its name (here it's the Wi-Fi adapter)
$main = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $MainIp -ErrorAction SilentlyContinue
if (-not $main) { throw "No adapter has $MainIp. Is this the lab laptop?" }
$alias = $main.InterfaceAlias
"Adapter: $alias"

if ($Remove) {
  foreach ($ip in $LabIps) {
    Remove-NetIPAddress -IPAddress $ip -Confirm:$false -ErrorAction SilentlyContinue
    "Removed $ip (if it was there)"
  }
  return
}

# Extra addresses need a static configuration (week 1 set .250 static)
if ((Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4).Dhcp -eq "Enabled") {
  throw "$alias uses DHCP. Set $MainIp as a static address first, then run this again."
}

foreach ($ip in $LabIps) {
  if (Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue) { "$ip is already on $alias"; continue }

  # Never take an address another device is using (that would knock it off the network)
  if (Test-Connection -ComputerName $ip -Count 2 -Quiet) {
    throw "$ip answers ping: another device is using it. Not adding it."
  }

  # SkipAsSource: Windows keeps sending its own traffic from .250, never from the lab IPs
  New-NetIPAddress -InterfaceAlias $alias -IPAddress $ip -PrefixLength 24 -SkipAsSource $true | Out-Null
  "Added $ip to $alias"
}

Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv4 |
  ForEach-Object { "{0}/{1}  skip-as-source={2}" -f $_.IPAddress, $_.PrefixLength, $_.SkipAsSource }
