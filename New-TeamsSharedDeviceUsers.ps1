# =============================================================================
# New-TeamsSharedDeviceUsers.ps1
#
# Creates Teams Shared Device accounts from a CSV and assigns licenses.
# Uses: AzureAD module (no Microsoft Graph)
#
# - Passwords are randomly generated per user (16 chars, complex)
# - Passwords never expire
# - No forced password change on first login
# - Credentials are saved to the log file !!TREAT IT WITH SENSITIVITY!!
#
# CSV Format (one column, header required):
#   UPN
#   shareddevice01@yourdomain.com
#   shareddevice02@yourdomain.com
#   ...
#
# Usage:
#   .\New-TeamsSharedDeviceUsers.ps1 -CsvPath ".\users.csv"
#
# Requirements:
#   Install-Module AzureAD
#
# Verify Teams License 
# Connect-AzureAD
# Get-AzureADSubscribedSku | Select-Object SkuPartNumber, ConsumedUnits, @{N="Available";E={$_.PrepaidUnits.Enabled - $_.ConsumedUnits}} | Format-Table -AutoSize
# =============================================================================

[CmdletBinding(SupportsShouldProcess)]
param (
    [Parameter(Mandatory = $true)]
    [string]$CsvPath,

    # Length of the randomly generated password for each user
    [Parameter(Mandatory = $false)]
    [int]$PasswordLength = 16
)

# =============================================================================
# CONFIGURATION — Edit these values before running
# =============================================================================

# SKU part number for Teams Shared Devices license.
# Common values:
#   "TEAMS_SHARED_DEVICES"          — Microsoft Teams Shared Devices
#   "MCOCAP"                        — Teams Phone (older shared device SKU)
# Run Get-AzureADSubscribedSku | Select SkuPartNumber to list your available SKUs.
$LicenseSkuPartNumber = "TEAMS_SHARED_DEVICES"

# Usage location required for license assignment (two-letter country code)
$UsageLocation = "CA"

# =============================================================================
# FUNCTIONS
# =============================================================================

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $entry = "[$timestamp] [$Level] $Message"
    Write-Host $entry -ForegroundColor $(switch ($Level) {
        "INFO"    { "Cyan" }
        "SUCCESS" { "Green" }
        "WARN"    { "Yellow" }
        "ERROR"   { "Red" }
        "CRED"    { "Magenta" }
        default   { "White" }
    })
    $entry | Out-File -FilePath $LogFile -Append -Encoding UTF8
}

function New-RandomPassword {
    param([int]$Length = 16)

    # Character pools — at least one from each group is guaranteed
    $upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"   # no I or O (avoids confusion)
    $lower   = "abcdefghjkmnpqrstuvwxyz"     # no i, l or o
    $digits  = "23456789"                    # no 0 or 1
    $special = "!@#$%^&*()-_=+"

    $allChars = ($upper + $lower + $digits + $special).ToCharArray()

    # Seed with one character from each required group
    $passwordChars = @(
        $upper.ToCharArray()   | Get-Random
        $lower.ToCharArray()   | Get-Random
        $digits.ToCharArray()  | Get-Random
        $special.ToCharArray() | Get-Random
    )

    # Fill the rest randomly
    for ($i = $passwordChars.Count; $i -lt $Length; $i++) {
        $passwordChars += $allChars | Get-Random
    }

    # Shuffle to avoid predictable positions
    return -join ($passwordChars | Sort-Object { Get-Random })
}

function Test-AzureADModule {
    if (-not (Get-Module -ListAvailable -Name AzureAD)) {
        Write-Log "AzureAD module not found. Run: Install-Module AzureAD" "ERROR"
        exit 1
    }
    Import-Module AzureAD -ErrorAction Stop
    Write-Log "AzureAD module loaded."
}

function Connect-ToAzureAD {
    try {
        # Test if already connected
        $null = Get-AzureADTenantDetail -ErrorAction Stop
        Write-Log "Already connected to AzureAD."
    }
    catch {
        Write-Log "Connecting to AzureAD — you will be prompted to sign in..."
        Connect-AzureAD -ErrorAction Stop | Out-Null
        Write-Log "Connected to AzureAD successfully."
    }
}

function Get-LicenseSku {
    param([string]$SkuPartNumber)
    $sku = Get-AzureADSubscribedSku | Where-Object { $_.SkuPartNumber -eq $SkuPartNumber }
    if (-not $sku) {
        Write-Log "License SKU '$SkuPartNumber' not found in your tenant." "ERROR"
        Write-Log "Available SKUs:" "WARN"
        Get-AzureADSubscribedSku | Select-Object SkuPartNumber, ConsumedUnits, @{N="Available";E={$_.PrepaidUnits.Enabled - $_.ConsumedUnits}} | Format-Table | Out-String | Write-Host
        exit 1
    }
    $available = $sku.PrepaidUnits.Enabled - $sku.ConsumedUnits
    Write-Log "Found SKU '$SkuPartNumber' — $available licenses available."
    if ($available -le 0) {
        Write-Log "No available licenses for '$SkuPartNumber'. Purchase more licenses before continuing." "ERROR"
        exit 1
    }
    return $sku
}

function New-SharedDeviceUser {
    param(
        [string]$UPN,
        [string]$Password,
        [string]$Location
    )

    $displayName  = ($UPN -split "@")[0]
    $mailNickname = $displayName -replace "[^a-zA-Z0-9]", ""

    # Check if user already exists
    $existing = Get-AzureADUser -Filter "UserPrincipalName eq '$UPN'" -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Log "User '$UPN' already exists — skipping creation." "WARN"
        return @{ User = $existing; Password = $null; IsNew = $false }
    }

    $passwordProfile = New-Object -TypeName Microsoft.Open.AzureAD.Model.PasswordProfile
    $passwordProfile.Password                      = $Password
    $passwordProfile.ForceChangePasswordNextLogin  = $false   # No forced reset

    try {
        $newUser = New-AzureADUser `
            -DisplayName $displayName `
            -UserPrincipalName $UPN `
            -MailNickName $mailNickname `
            -AccountEnabled $true `
            -UsageLocation $Location `
            -PasswordProfile $passwordProfile `
            -PasswordPolicies "DisablePasswordExpiration"   # Password never expires

        Write-Log "Created user: $UPN" "SUCCESS"
        return @{ User = $newUser; Password = $Password; IsNew = $true }
    }
    catch {
        Write-Log "Failed to create user '$UPN': $_" "ERROR"
        return @{ User = $null; Password = $null; IsNew = $false }
    }
}

function Set-UserLicense {
    param(
        [Microsoft.Open.AzureAD.Model.User]$User,
        [Microsoft.Open.AzureAD.Model.SubscribedSku]$Sku
    )

    # Check if license already assigned
    $assignedLicenses = (Get-AzureADUserLicenseDetail -ObjectId $User.ObjectId -ErrorAction SilentlyContinue).SkuId
    if ($assignedLicenses -contains $Sku.SkuId) {
        Write-Log "License already assigned to '$($User.UserPrincipalName)' — skipping." "WARN"
        return
    }

    $license = New-Object -TypeName Microsoft.Open.AzureAD.Model.AssignedLicense
    $license.SkuId = $Sku.SkuId

    $licensesToAssign = New-Object -TypeName Microsoft.Open.AzureAD.Model.AssignedLicenses
    $licensesToAssign.AddLicenses = $license
    $licensesToAssign.RemoveLicenses = @()

    try {
        Set-AzureADUserLicense -ObjectId $User.ObjectId -AssignedLicenses $licensesToAssign
        Write-Log "License '$LicenseSkuPartNumber' assigned to '$($User.UserPrincipalName)'" "SUCCESS"
    }
    catch {
        Write-Log "Failed to assign license to '$($User.UserPrincipalName)': $_" "ERROR"
    }
}

# =============================================================================
# MAIN
# =============================================================================

# Set up log file next to the script
$LogFile = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "TeamsSharedDevices_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

Write-Log "===== New-TeamsSharedDeviceUsers.ps1 started ====="
Write-Log "CSV Path     : $CsvPath"
Write-Log "License SKU  : $LicenseSkuPartNumber"
Write-Log "Usage Location: $UsageLocation"
Write-Log "Log File     : $LogFile"

# 1 — Validate CSV
if (-not (Test-Path $CsvPath)) {
    Write-Log "CSV file not found: $CsvPath" "ERROR"
    exit 1
}

$users = Import-Csv -Path $CsvPath
if (-not ($users | Get-Member -Name "UPN" -ErrorAction SilentlyContinue)) {
    Write-Log "CSV must contain a 'UPN' column header." "ERROR"
    exit 1
}

$upnList = $users | Where-Object { $_.UPN -match "@" } | Select-Object -ExpandProperty UPN
Write-Log "Found $($upnList.Count) valid UPN(s) in CSV."

if ($upnList.Count -eq 0) {
    Write-Log "No valid UPNs found in CSV. Exiting." "ERROR"
    exit 1
}

# 2 — Load module & connect
Test-AzureADModule
Connect-ToAzureAD

# 3 — Validate license SKU up front
$sku = Get-LicenseSku -SkuPartNumber $LicenseSkuPartNumber

# 4 — Process each user
$results = @{ Created = 0; Skipped = 0; LicensedOK = 0; LicenseFailed = 0; Failed = 0 }

foreach ($upn in $upnList) {
    $upn = $upn.Trim()
    Write-Log "--- Processing: $upn"

    # Generate a unique random password for this user
    $password = New-RandomPassword -Length $PasswordLength

    $result = New-SharedDeviceUser `
        -UPN $upn `
        -Password $password `
        -Location $UsageLocation

    if ($null -eq $result.User) {
        $results.Failed++
        continue
    }

    # Ensure UsageLocation is set (catches existing users that may lack it)
    if (-not $result.User.UsageLocation) {
        Set-AzureADUser -ObjectId $result.User.ObjectId -UsageLocation $UsageLocation
    }

    # Ensure password never expires on existing users too
    Set-AzureADUser -ObjectId $result.User.ObjectId -PasswordPolicies "DisablePasswordExpiration"

    Set-UserLicense -User $result.User -Sku $sku
    $results.LicensedOK++

    # Log credentials — only shown for newly created accounts
    if ($result.IsNew) {
        $results.Created++
        Write-Log "CREDENTIAL  UPN: $upn  |  Password: $($result.Password)" "CRED"
    } else {
        $results.Skipped++
    }
}

# 5 — Summary
Write-Log "===== Run Complete ====="
Write-Log "Created       : $($results.Created)"
Write-Log "Skipped (exist): $($results.Skipped)"
Write-Log "Licensed OK   : $($results.LicensedOK)"
Write-Log "Failed        : $($results.Failed)"
Write-Log "Log saved to  : $LogFile"