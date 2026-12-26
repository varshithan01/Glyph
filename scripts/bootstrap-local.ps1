$ErrorActionPreference = "Stop"
$envPath = Join-Path (Get-Location) ".env"
if (Test-Path -LiteralPath $envPath) {
    throw "A .env file already exists. It was left untouched."
}

function New-Secret([int]$Bytes = 32) {
    $buffer = [byte[]]::new($Bytes)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($buffer)
    return [Convert]::ToHexString($buffer).ToLowerInvariant()
}

$cookieBytes = [byte[]]::new(32)
[System.Security.Cryptography.RandomNumberGenerator]::Fill($cookieBytes)
$values = [ordered]@{
    GLYPH_PROXY_PORT = "8888"
    GLYPH_DASHBOARD_PORT = "4180"
    GLYPH_TLS_INSPECTION_ENABLED = "false"
    GLYPH_ADMIN_EMAIL = "admin@localhost"
    GLYPH_INTERNAL_TOKEN = (New-Secret)
    OIDC_CLIENT_SECRET = (New-Secret)
    OAUTH2_PROXY_COOKIE_SECRET = [Convert]::ToBase64String($cookieBytes)
    KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME = "glyph-admin"
    KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD = (New-Secret 24)
    GLYPH_ADMIN_PASSWORD = (New-Secret 24)
    CLICKHOUSE_USER = "glyph"
    CLICKHOUSE_PASSWORD = (New-Secret)
    GRAFANA_ADMIN_USER = "glyphadmin"
    GRAFANA_ADMIN_PASSWORD = (New-Secret 24)
    THREAT_FEED_URL = "https://urlhaus.abuse.ch/downloads/hostfile/"
    DNS_UPSTREAM = "1.1.1.1"
}
$contents = foreach ($entry in $values.GetEnumerator()) {
    "$($entry.Key)=$($entry.Value)"
}
Set-Content -LiteralPath $envPath -Value $contents -Encoding ascii
Write-Output "Generated local-only development credentials in .env. They are ignored by Git."
