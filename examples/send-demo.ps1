# Synthetic demo. Use only against the local receiver. PowerShell 5.1+.
$ErrorActionPreference = 'Stop'
if (-not $env:WEBHOOK_SECRET) { throw 'Set WEBHOOK_SECRET in this shell first.' }
$encoded = $env:WEBHOOK_SECRET.Replace('-', '+').Replace('_', '/')
$encoded += '=' * ((4 - $encoded.Length % 4) % 4)
$key = [Convert]::FromBase64String($encoded)
$nonceBytes = New-Object byte[] 18
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($nonceBytes) } finally { $rng.Dispose() }
$nonce = [Convert]::ToBase64String($nonceBytes).TrimEnd('=').Replace('+','-').Replace('/','_')
$ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString([Globalization.CultureInfo]::InvariantCulture)
$body = '{"id":"demo-001","type":"demo.created","payload":{"label":"fictional"}}'
$bytes = [Text.Encoding]::UTF8.GetBytes("webhook-guard-v1`n$ts`n$nonce`n$body")
$hmac = [Security.Cryptography.HMACSHA256]::new($key)
try {
    $sig = ([BitConverter]::ToString($hmac.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()
} finally { $hmac.Dispose() }
$port = if ($env:WEBHOOK_PORT) { [int]$env:WEBHOOK_PORT } else { 8088 }
Invoke-RestMethod -Uri "http://127.0.0.1:$port/webhooks" -Method Post -ContentType 'application/json' -Headers @{
    'X-Webhook-Timestamp' = $ts
    'X-Webhook-Nonce' = $nonce
    'X-Webhook-Signature' = $sig
} -Body ([Text.Encoding]::UTF8.GetBytes($body))
