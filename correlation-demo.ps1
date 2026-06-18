$ErrorActionPreference = "Continue"

$ProxyBase = "http://localhost:8000/api/proxy"
$DelaySeconds = 1

# Optional:
# Add a real local Juice Shop demo account here to include the
# successful-login and sensitive-access stages.
$DemoEmail = ""
$DemoPassword = ""

function Send-DemoRequest {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Method,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [object]$Body = $null,

        [hashtable]$Headers = @{}
    )

    $Uri = "$ProxyBase$Path"

    Write-Host ""
    Write-Host "[$Method] $Uri" -ForegroundColor Cyan

    try {
        $Params = @{
            Uri             = $Uri
            Method          = $Method
            Headers         = $Headers
            UseBasicParsing = $true
            TimeoutSec      = 20
        }

        if ($null -ne $Body) {
            $Params["ContentType"] = "application/json"
            $Params["Body"] = ($Body | ConvertTo-Json -Depth 10)
        }

        $Response = Invoke-WebRequest @Params

        Write-Host "Status: $($Response.StatusCode)" -ForegroundColor Green
        return $Response
    }
    catch {
        $StatusCode = $null

        if ($_.Exception.Response) {
            try {
                $StatusCode = [int]$_.Exception.Response.StatusCode
            }
            catch {
                $StatusCode = "Unknown"
            }
        }

        Write-Host "Status: $StatusCode" -ForegroundColor Yellow
        Write-Host "The request failure is acceptable for this demo."
        return $null
    }
    finally {
        Start-Sleep -Seconds $DelaySeconds
    }
}

Write-Host "============================================"
Write-Host "WADS Correlation Demo"
Write-Host "Target: Local Juice Shop through local proxy"
Write-Host "============================================"

# ---------------------------------------------------------
# Stage 1: Reconnaissance / endpoint probing
# ---------------------------------------------------------

Write-Host ""
Write-Host "STAGE 1 - Reconnaissance" -ForegroundColor Magenta

$ReconPaths = @(
    "/",
    "/rest/products/search?q=apple",
    "/rest/products/search?q=juice",
    "/api/Users",
    "/admin",
    "/administration",
    "/api/admin",
    "/rest/admin"
)

foreach ($Path in $ReconPaths) {
    Send-DemoRequest -Method "GET" -Path $Path | Out-Null
}

# ---------------------------------------------------------
# Stage 2: Username enumeration-like behaviour
# ---------------------------------------------------------

Write-Host ""
Write-Host "STAGE 2 - Username Enumeration Attempts" -ForegroundColor Magenta

$CandidateEmails = @(
    "admin@juice-sh.op",
    "administrator@juice-sh.op",
    "support@juice-sh.op",
    "security@juice-sh.op",
    "test@juice-sh.op"
)

foreach ($Email in $CandidateEmails) {
    $LoginBody = @{
        email    = $Email
        password = "WrongDemoPassword!"
    }

    Send-DemoRequest `
        -Method "POST" `
        -Path "/rest/user/login" `
        -Body $LoginBody | Out-Null
}

# ---------------------------------------------------------
# Stage 3: Repeated failed login / brute-force pattern
# ---------------------------------------------------------

Write-Host ""
Write-Host "STAGE 3 - Repeated Failed Login Attempts" -ForegroundColor Magenta

$Passwords = @(
    "admin",
    "admin123",
    "password",
    "Password123",
    "Welcome123",
    "WrongPassword1!",
    "WrongPassword2!",
    "WrongPassword3!"
)

foreach ($Password in $Passwords) {
    $LoginBody = @{
        email    = "admin@juice-sh.op"
        password = $Password
    }

    Send-DemoRequest `
        -Method "POST" `
        -Path "/rest/user/login" `
        -Body $LoginBody | Out-Null
}

# ---------------------------------------------------------
# Stage 4: Optional successful login
# ---------------------------------------------------------

$AccessToken = $null

if (
    -not [string]::IsNullOrWhiteSpace($DemoEmail) -and
    -not [string]::IsNullOrWhiteSpace($DemoPassword)
) {
    Write-Host ""
    Write-Host "STAGE 4 - Successful Login" -ForegroundColor Magenta

    $SuccessfulLoginBody = @{
        email    = $DemoEmail
        password = $DemoPassword
    }

    try {
        $LoginResponse = Invoke-RestMethod `
            -Uri "$ProxyBase/rest/user/login" `
            -Method POST `
            -ContentType "application/json" `
            -Body ($SuccessfulLoginBody | ConvertTo-Json) `
            -TimeoutSec 20

        Write-Host "Successful login request completed." -ForegroundColor Green

        if ($LoginResponse.authentication.token) {
            $AccessToken = $LoginResponse.authentication.token
        }
        elseif ($LoginResponse.token) {
            $AccessToken = $LoginResponse.token
        }
        elseif ($LoginResponse.data.token) {
            $AccessToken = $LoginResponse.data.token
        }
    }
    catch {
        Write-Host "Configured demo login was not accepted." -ForegroundColor Yellow
    }

    Start-Sleep -Seconds $DelaySeconds
}
else {
    Write-Host ""
    Write-Host "STAGE 4 skipped." -ForegroundColor Yellow
    Write-Host "Add a local Juice Shop demo account to `$DemoEmail and `$DemoPassword to include successful authentication."
}

# ---------------------------------------------------------
# Stage 5: Sensitive endpoint access
# ---------------------------------------------------------

Write-Host ""
Write-Host "STAGE 5 - Sensitive Endpoint Access" -ForegroundColor Magenta

$SensitiveHeaders = @{}

if ($AccessToken) {
    $SensitiveHeaders["Authorization"] = "Bearer $AccessToken"
}

$SensitivePaths = @(
    "/api/Users",
    "/rest/admin/application-version",
    "/rest/admin/application-configuration",
    "/administration"
)

foreach ($Path in $SensitivePaths) {
    Send-DemoRequest `
        -Method "GET" `
        -Path $Path `
        -Headers $SensitiveHeaders | Out-Null
}

Write-Host ""
Write-Host "============================================"
Write-Host "Correlation traffic generation completed."
Write-Host "Wait 5-15 seconds for processing."
Write-Host "============================================"

Start-Sleep -Seconds 10
