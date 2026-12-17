<#
.SYNOPSIS
  Attack 5 check: would Keycloak let JavaScript on ANY website read responses
  made with this token? Calls the userinfo endpoint as if from evil.example.

.EXAMPLE
  .\scripts\check-cors.ps1 -Token "<access token>"
#>
param(
  [Parameter(Mandatory)] [string] $Token,
  [string] $Origin = 'https://evil.example'
)

$envFile = Join-Path $PSScriptRoot '..\.env'
Get-Content $envFile | Where-Object { $_ -match '^\s*[^#].*=' } | ForEach-Object {
  $name, $value = $_ -split '=', 2
  Set-Variable -Name "env_$($name.Trim())" -Value $value.Trim() -Scope Script
}

# 1. What the token itself says (Keycloak copies the client's Web Origins into it).
$payload = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
$payload = $payload.PadRight($payload.Length + (4 - $payload.Length % 4) % 4, '=')
$claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
Write-Host "Token client (azp): $($claims.azp)"
Write-Host "allowed-origins in token: $(if ($claims.'allowed-origins') { $claims.'allowed-origins' -join ', ' } else { '(none)' })"

# 2. What Keycloak answers to a browser on another site.
$userinfo = "$env_OIDC_ISSUER/protocol/openid-connect/userinfo"
try {
  $r = Invoke-WebRequest -Uri $userinfo -UseBasicParsing -Headers @{ Authorization = "Bearer $Token"; Origin = $Origin }
  $acao = $r.Headers['Access-Control-Allow-Origin']
} catch {
  Write-Host "Request failed: $($_.Exception.Message)"
  return
}

if ($acao) {
  Write-Host "ATTACK WORKED: Access-Control-Allow-Origin: $acao" -ForegroundColor Red
  Write-Host "JavaScript on $Origin may read this response in the victim's browser."
} else {
  Write-Host "ATTACK BLOCKED: no Access-Control-Allow-Origin header for $Origin" -ForegroundColor Green
  Write-Host "The browser will refuse to show this response to $Origin."
}
