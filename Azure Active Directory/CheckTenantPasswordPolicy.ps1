# Microsoft Entra Smart Lockout - Read-only configuration check

$Token = az account get-access-token `
    --resource-type ms-graph `
    --query accessToken `
    -o tsv

$Headers = @{
    Authorization = "Bearer $Token"
}

$Settings = Invoke-RestMethod `
    -Uri 'https://graph.microsoft.com/v1.0/groupSettings' `
    -Headers $Headers `
    -Method Get

$Policy = @(
    $Settings.value |
    Where-Object { $_.displayName -eq 'Password Rule Settings' }
)

Write-Host "`nMicrosoft Entra Smart Lockout" -ForegroundColor Cyan

if ($Policy.Count -eq 0) {
    Write-Host "[INFO] No custom Password Rule Settings object found." -ForegroundColor Yellow
    Write-Host "[INFO] Documented public-cloud defaults:" -ForegroundColor Cyan
    Write-Host "  Lockout threshold: 10 failed attempts"
    Write-Host "  Initial lockout:   60 seconds"
    Write-Host "[NOTE] Defaults expected; runtime enforcement not verified."
}
else {
    $Policy |
        Select-Object -ExpandProperty values |
        Format-Table name, value -AutoSize
}

Remove-Variable Token, Headers -ErrorAction SilentlyContinue