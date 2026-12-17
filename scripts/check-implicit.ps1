<#
.SYNOPSIS
  Defence check: does Keycloak let this client use the implicit flow at all?

.EXAMPLE
  .\scripts\check-implicit.ps1 -Client hardened
  .\scripts\check-implicit.ps1 -Client vulnerable
#>
param(
  [Parameter(Mandatory)] [ValidateSet('vulnerable', 'hardened')] [string] $Client
)

$envFile = Join-Path $PSScriptRoot '..\.env'
Get-Content $envFile | Where-Object { $_ -match '^\s*[^#].*=' } | ForEach-Object {
  $name, $value = $_ -split '=', 2
  Set-Variable -Name "env_$($name.Trim())" -Value $value.Trim() -Scope Script
}

$base = if ($env_APP_BASE_URL) { $env_APP_BASE_URL } else { 'http://localhost:3000' }
if ($Client -eq 'vulnerable') {
  $clientId = if ($env_OIDC_VULN_CLIENT_ID) { $env_OIDC_VULN_CLIENT_ID } else { 'playground-vulnerable' }
  $redirect = "$base/vuln/implicit-callback"
} else {
  $clientId = $env_OIDC_CLIENT_ID
  $redirect = "$base/callback"
}

$query = @{
  client_id     = $clientId
  response_type = 'id_token token'
  redirect_uri  = $redirect
  scope         = 'openid'
  state         = [guid]::NewGuid().ToString('N')
  nonce         = [guid]::NewGuid().ToString('N')
}
$qs  = ($query.GetEnumerator() | ForEach-Object { "$($_.Key)=$([uri]::EscapeDataString($_.Value))" }) -join '&'
$url = "$env_OIDC_ISSUER/protocol/openid-connect/auth?$qs"
Write-Host "Asking Keycloak for an implicit-flow sign-in as $clientId"

Add-Type -AssemblyName System.Net.Http   # needed in Windows PowerShell 5.1
$h = [System.Net.Http.HttpClientHandler]::new()
$h.AllowAutoRedirect = $false
$http = [System.Net.Http.HttpClient]::new($h)
$resp = $http.GetAsync($url).GetAwaiter().GetResult()
$location = $resp.Headers.Location

if ($location -and $location.ToString() -match 'error=') {
  $frag = $location.ToString().Split('#', 2)[-1]
  Write-Host "REFUSED by Keycloak:" -ForegroundColor Green
  [uri]::UnescapeDataString($frag).Split('&') | Where-Object { $_ -match '^error' } | ForEach-Object { Write-Host "  $_" }
} elseif ([int]$resp.StatusCode -eq 200) {
  Write-Host "ALLOWED: Keycloak shows its sign-in page and would return tokens in the URL." -ForegroundColor Red
} else {
  Write-Host "Unexpected answer: HTTP $([int]$resp.StatusCode) $location"
}
