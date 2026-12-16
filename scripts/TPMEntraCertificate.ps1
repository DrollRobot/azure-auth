<#
.SYNOPSIS
    Create, list, export and remove TPM-backed certificates for Entra ID app sign-in.

.DESCRIPTION
    An Entra ID app registration can sign in with a certificate. The app
    registration holds the public certificate. The machine that signs in holds
    the private key and signs with it.

    The script does one of four things, chosen by a switch:

      -New     Create a self-signed RSA certificate in the Windows certificate
               store, then write its public certificate to a .cer file, to
               upload to the app registration. The private key cannot be
               exported, so it cannot be copied off the machine. By default the
               Microsoft Platform Crypto Provider creates the key in the TPM
               chip, and the TPM signs with it. The key usage is Digital
               Signature.
      -List    List the certificates in a store. The script does this when no
               switch is given.
      -Export  Write the public certificate of one certificate to a .cer file.
      -Remove  Delete one certificate and its private key. The script asks
               first.

    -Export and -Remove act on exactly one certificate, chosen by -Subject or
    -Thumbprint. When more than one certificate has the subject, the script
    stops and lists their thumbprints.

    -New and -Export return an object with the certificate's Subject,
    Thumbprint, NotAfter, HasPrivateKey and CerFile. -List returns one object
    per certificate, with Subject, Thumbprint, NotAfter and HasPrivateKey.
    -Remove returns nothing.

    A program that signs in with the certificate looks for it in one store.
    azure-auth's certificate_thumbprint sign-in, for example, looks in the My
    store of CurrentUser, or of LocalMachine when told to. Keep the default
    -Location and -Store unless the program is told where else to look.

    This is a standalone utility. It depends on no particular project, and can
    be copied and used as it is. It runs on Windows only.

.PARAMETER New
    Create a certificate. Needs -Subject.

.PARAMETER List
    List certificates. The script does this when no switch is given.

.PARAMETER Export
    Write the public certificate of one certificate to a .cer file. Needs
    -Subject or -Thumbprint.

.PARAMETER Remove
    Delete one certificate and its private key. Needs -Subject or -Thumbprint.
    The script asks before deleting. -Confirm:$false deletes without asking.
    -WhatIf shows what would be deleted, and deletes nothing.

.PARAMETER Subject
    The certificate's subject. A name without "=" gets "CN=" in front, so
    "my-app" means "CN=my-app". Subjects are compared whole, ignoring case.

      -New              The new certificate's subject. No certificate in the
                        store may have it already.
      -List             List only the certificates with this subject.
      -Export, -Remove  The certificate to act on.

.PARAMETER Thumbprint
    The certificate's SHA-1 thumbprint: 40 characters, 0-9 and A-F. Every
    other character is removed first. So spaces, colons, and the invisible
    character Windows adds when you copy a thumbprint from the certificate
    dialog, do no harm.

      -List             List only the certificate with this thumbprint.
      -Export, -Remove  The certificate to act on.

.PARAMETER ExportPath
    Where -New and -Export write the public certificate. Alias: -Path. A
    relative path is relative to the current PowerShell folder.

      - An existing folder: the file is <common name>.cer inside it.
      - A path that ends in \ or /: must be an existing folder.
      - Any other path: the file itself. Its folder must exist.

    Default: <common name>.cer in the current folder. The script never creates
    a folder, and never overwrites a file.

.PARAMETER Provider
    -New only. The CNG key storage provider that creates and holds the private
    key. Default: "Microsoft Platform Crypto Provider", which keeps the key in
    the TPM, and needs a working TPM. "Microsoft Software Key Storage Provider"
    keeps a non-exportable key in software, for a machine without a TPM.

.PARAMETER KeyLength
    -New only. RSA key length in bits: 2048 (default), 3072 or 4096. Many TPMs
    accept 2048 only.

.PARAMETER ValidYears
    -New only. Certificate lifetime in years, 1 to 10. Default: 2.

.PARAMETER Location
    Certificate store location: "CurrentUser" (default) or "LocalMachine".
    Creating or removing a certificate in LocalMachine needs an elevated shell.

.PARAMETER Store
    Store name. Default: "My" (Personal).

.EXAMPLE
    .\TPMEntraCertificate.ps1 -New -Subject my-app

    Creates CN=my-app in CurrentUser\My, with its private key in the TPM, and
    writes my-app.cer in the current folder.

.EXAMPLE
    .\TPMEntraCertificate.ps1 -New -Subject my-app -Path .\certs\

    Writes my-app.cer in the existing certs folder.

.EXAMPLE
    .\TPMEntraCertificate.ps1

    Lists the certificates in CurrentUser\My.

.EXAMPLE
    .\TPMEntraCertificate.ps1 -List -Subject my-app

    Lists the certificates whose subject is CN=my-app.

.EXAMPLE
    .\TPMEntraCertificate.ps1 -Export -Thumbprint <thumbprint> -Path $HOME\Desktop

    Writes the certificate's public part to <common name>.cer on the Desktop.

.EXAMPLE
    .\TPMEntraCertificate.ps1 -Remove -Subject my-app -WhatIf

    Shows which certificate -Remove would delete, and deletes nothing.

.EXAMPLE
    .\TPMEntraCertificate.ps1 -Remove -Subject my-app

    Asks, then deletes CN=my-app and its private key.
#>
# Below the help block: PowerShell ignores a help block that has a #Requires line above it.
#Requires -Version 5.1
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    "PSAvoidUsingWriteHost", "",
    Justification = "Next steps go to the console; the objects go to the pipeline."
)]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    "PSUseDeclaredVarsMoreThanAssignments", "ScriptVersion",
    Justification = "ScriptVersion states the script's version for people who read the file."
)]
[CmdletBinding(
    DefaultParameterSetName = "List",
    PositionalBinding = $false,
    SupportsShouldProcess,
    ConfirmImpact = "High"
)]
param(
    [Parameter(Mandatory, ParameterSetName = "New")]
    [switch]$New,

    [Parameter(ParameterSetName = "List")]
    [switch]$List,

    [Parameter(Mandatory, ParameterSetName = "ExportBySubject")]
    [Parameter(Mandatory, ParameterSetName = "ExportByThumbprint")]
    [switch]$Export,

    [Parameter(Mandatory, ParameterSetName = "RemoveBySubject")]
    [Parameter(Mandatory, ParameterSetName = "RemoveByThumbprint")]
    [switch]$Remove,

    [Parameter(Mandatory, ParameterSetName = "New")]
    [Parameter(ParameterSetName = "List")]
    [Parameter(Mandatory, ParameterSetName = "ExportBySubject")]
    [Parameter(Mandatory, ParameterSetName = "RemoveBySubject")]
    [ValidateNotNullOrEmpty()]
    [string]$Subject,

    [Parameter(ParameterSetName = "List")]
    [Parameter(Mandatory, ParameterSetName = "ExportByThumbprint")]
    [Parameter(Mandatory, ParameterSetName = "RemoveByThumbprint")]
    [ValidateNotNullOrEmpty()]
    [string]$Thumbprint,

    [Parameter(ParameterSetName = "New")]
    [Parameter(ParameterSetName = "ExportBySubject")]
    [Parameter(ParameterSetName = "ExportByThumbprint")]
    [Alias("Path")]
    [ValidateNotNullOrEmpty()]
    [string]$ExportPath,

    [Parameter(ParameterSetName = "New")]
    [ValidateNotNullOrEmpty()]
    [string]$Provider = "Microsoft Platform Crypto Provider",

    [Parameter(ParameterSetName = "New")]
    [ValidateSet(2048, 3072, 4096)]
    [int]$KeyLength = 2048,

    [Parameter(ParameterSetName = "New")]
    [ValidateRange(1, 10)]
    [int]$ValidYears = 2,

    [ValidateSet("CurrentUser", "LocalMachine")]
    [string]$Location = "CurrentUser",

    [ValidateNotNullOrEmpty()]
    [string]$Store = "My"
)

$ScriptVersion = "2.0.0"
$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3.0

# $IsWindows exists in PowerShell 6 and later only. Windows PowerShell runs on Windows only.
if ($PSVersionTable.PSEdition -eq "Core" -and -not $IsWindows) {
    throw "This script needs Windows: it uses the Windows certificate store."
}

function ConvertTo-Subject {
    <#
    .SYNOPSIS
        Return a subject as a distinguished name: a name without "=" gets "CN=" in front.
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )
    if ($Value -match "=") {
        return $Value
    }
    return "CN=$Value"
}

function ConvertTo-Thumbprint {
    <#
    .SYNOPSIS
        Return a SHA-1 thumbprint as 40 upper-case hexadecimal characters.

    .DESCRIPTION
        Every character other than 0-9 and A-F is removed first: spaces, colons,
        and the invisible left-to-right mark (U+200E) that Windows puts in front
        of a thumbprint copied from the certificate dialog.
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )
    $hex = ($Value -replace "[^0-9A-Fa-f]", "").ToUpperInvariant()
    if ($hex.Length -ne 40) {
        throw ("'$Value' is not a SHA-1 thumbprint. A thumbprint has 40 hexadecimal " +
            "characters (0-9, A-F); this has $($hex.Length).")
    }
    return $hex
}

function Get-StoreCertificate {
    <#
    .SYNOPSIS
        Return the certificates in a store, optionally only those with a subject or a
        thumbprint, sorted by expiry date.
    #>
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        [Parameter(Mandatory)]
        [string]$StorePath,

        [string]$Subject,

        [string]$Thumbprint
    )
    Get-ChildItem -Path $StorePath |
        Where-Object {
            (-not $Subject -or $_.Subject -eq $Subject) -and
            (-not $Thumbprint -or $_.Thumbprint -eq $Thumbprint)
        } |
        Sort-Object -Property NotAfter
}

function Select-OneCertificate {
    <#
    .SYNOPSIS
        Return the one certificate in a store with a subject or a thumbprint.

    .DESCRIPTION
        Throws when no certificate matches, or when more than one does. Two
        certificates can have the same subject. The error then lists their
        thumbprints, so one can be given with -Thumbprint.
    #>
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        [Parameter(Mandatory)]
        [string]$StorePath,

        [string]$Subject,

        [string]$Thumbprint
    )
    $matched = @(Get-StoreCertificate -StorePath $StorePath -Subject $Subject -Thumbprint $Thumbprint)
    $wanted = if ($Thumbprint) { "thumbprint $Thumbprint" } else { "subject '$Subject'" }
    if ($matched.Count -eq 0) {
        throw "No certificate in $StorePath has $wanted."
    }
    if ($matched.Count -gt 1) {
        $lines = $matched | ForEach-Object {
            "  $($_.Thumbprint)  expires $($_.NotAfter.ToString('yyyy-MM-dd'))"
        }
        throw ("$($matched.Count) certificates in $StorePath have ${wanted}. Choose one " +
            "with -Thumbprint:`n" + ($lines -join "`n"))
    }
    return $matched[0]
}

function Get-CerFileName {
    <#
    .SYNOPSIS
        Return the default .cer file name for a subject: its common name (CN), with
        every character that is not a letter, digit, ".", "-" or "_" replaced by "_".
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Subject,

        # The name to use when the subject has no common name.
        [Parameter(Mandatory)]
        [string]$Fallback
    )
    $match = [regex]::Match($Subject, "(?:^|,)\s*CN=([^,]+)", "IgnoreCase")
    $name = if ($match.Success) { $match.Groups[1].Value.Trim() } else { $Fallback }
    return ($name -replace "[^\w.-]", "_") + ".cer"
}

function Resolve-CerFilePath {
    <#
    .SYNOPSIS
        Turn the -ExportPath value into the full path of a .cer file that does not exist yet.

    .DESCRIPTION
        A relative path is relative to the current PowerShell folder. An existing
        folder gets FileName inside it. A path that ends in \ or / must be an
        existing folder. Any other path is the file itself, and its folder must
        exist. With no path, the file is FileName in the current folder.

        Throws when the folder does not exist, or the file already exists. No
        folder is created and no file is overwritten.
    #>
    [OutputType([string])]
    param(
        [AllowEmptyString()]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$FileName
    )
    if (-not $Path) {
        $Path = (Get-Location -PSProvider FileSystem).ProviderPath
    }
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (Test-Path -LiteralPath $fullPath -PathType Container) {
        $file = Join-Path -Path $fullPath -ChildPath $FileName
    }
    elseif ($Path -match "[\\/]$") {
        throw "Export folder does not exist: $fullPath"
    }
    else {
        $file = $fullPath
        $folder = Split-Path -Path $file -Parent
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
            throw "Export folder does not exist: $folder"
        }
    }
    if (Test-Path -LiteralPath $file) {
        throw "$file already exists. Delete it, or give another -ExportPath."
    }
    return $file
}

function Test-MediumImpactCheck {
    <#
    .SYNOPSIS
        Return whether a change of medium impact, creating a certificate or writing a
        .cer file, goes through ShouldProcess.

    .DESCRIPTION
        The script declares ConfirmImpact High, so that -Remove asks before it
        deletes. ShouldProcess asks when $ConfirmPreference is at or below the
        command's impact, and the default $ConfirmPreference is High. A change
        of medium impact should ask only when $ConfirmPreference is Medium or
        lower, as it is with -Confirm. So at High, without -WhatIf, the change
        skips ShouldProcess and goes ahead without asking. With -WhatIf, it goes
        through ShouldProcess, which describes the change and makes none.
    #>
    [OutputType([bool])]
    param()
    return -not ($ConfirmPreference -eq "High" -and -not $WhatIfPreference)
}

function ConvertTo-CertificateInfo {
    <#
    .SYNOPSIS
        Return the object -New, -List and -Export output for a certificate.
    #>
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,

        # The .cer file written for it, by -New or -Export.
        [string]$CerFile
    )
    $info = [ordered]@{
        Subject       = $Certificate.Subject
        Thumbprint    = $Certificate.Thumbprint
        NotAfter      = $Certificate.NotAfter
        HasPrivateKey = $Certificate.HasPrivateKey
    }
    if ($CerFile) {
        $info.CerFile = $CerFile
    }
    return [pscustomobject]$info
}

function Export-PublicCertificate {
    <#
    .SYNOPSIS
        Write a certificate's public part to a .cer file (DER), never its private key.
    #>
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,

        [Parameter(Mandatory)]
        [string]$FilePath
    )
    # The script has already asked, if it was to ask.
    Export-Certificate -Cert $Certificate -FilePath $FilePath -Type CERT -NoClobber -Confirm:$false |
        Out-Null
}

$storePath = "Cert:\$Location\$Store"
$subjectName = if ($PSBoundParameters.ContainsKey("Subject")) { ConvertTo-Subject $Subject } else { "" }
$thumbprintHex = if ($PSBoundParameters.ContainsKey("Thumbprint")) { ConvertTo-Thumbprint $Thumbprint } else { "" }

if ($New) {
    if (@(Get-StoreCertificate -StorePath $storePath -Subject $subjectName).Count -gt 0) {
        throw ("A certificate in $storePath already has subject '$subjectName'. Remove it " +
            "with -Remove, or choose another subject.")
    }
    # The .cer file is checked before the certificate is created, so that a bad path
    # fails without leaving a certificate behind.
    $cerFile = Resolve-CerFilePath -Path $ExportPath `
        -FileName (Get-CerFileName -Subject $subjectName -Fallback $subjectName)
    $action = "Create certificate '$subjectName' with provider '$Provider', and write $cerFile"
    if ((Test-MediumImpactCheck) -and -not $PSCmdlet.ShouldProcess($storePath, $action)) {
        return
    }

    $certParams = @{
        Subject           = $subjectName
        CertStoreLocation = $storePath
        KeyAlgorithm      = "RSA"
        KeyLength         = $KeyLength
        Provider          = $Provider
        KeyExportPolicy   = "NonExportable"
        Type              = "Custom"
        KeyUsage          = "DigitalSignature"
        NotAfter          = (Get-Date).AddYears($ValidYears)
        Confirm           = $false
    }
    $certificate = New-SelfSignedCertificate @certParams
    Export-PublicCertificate -Certificate $certificate -FilePath $cerFile

    Write-Host "Created '$($certificate.Subject)' in $storePath, with provider '$Provider'."
    Write-Host ("Next: upload $cerFile to the app registration, under Certificates & secrets " +
        "> Certificates. Then sign in with thumbprint $($certificate.Thumbprint).")
    ConvertTo-CertificateInfo -Certificate $certificate -CerFile $cerFile
}
elseif ($Export) {
    $certificate = Select-OneCertificate -StorePath $storePath -Subject $subjectName -Thumbprint $thumbprintHex
    $cerFile = Resolve-CerFilePath -Path $ExportPath `
        -FileName (Get-CerFileName -Subject $certificate.Subject -Fallback $certificate.Thumbprint)
    $target = "'$($certificate.Subject)' ($($certificate.Thumbprint))"
    $action = "Write the public certificate to $cerFile"
    if ((Test-MediumImpactCheck) -and -not $PSCmdlet.ShouldProcess($target, $action)) {
        return
    }
    Export-PublicCertificate -Certificate $certificate -FilePath $cerFile
    ConvertTo-CertificateInfo -Certificate $certificate -CerFile $cerFile
}
elseif ($Remove) {
    $certificate = Select-OneCertificate -StorePath $storePath -Subject $subjectName -Thumbprint $thumbprintHex
    $target = "'$($certificate.Subject)' ($($certificate.Thumbprint)) in $storePath"
    if ($PSCmdlet.ShouldProcess($target, "Delete the certificate and its private key")) {
        # -DeleteKey deletes the private key too, so no unused key is left in the TPM.
        Remove-Item -LiteralPath $certificate.PSPath -DeleteKey -Confirm:$false
        Write-Host ("Removed $target and its private key. Also delete the certificate from " +
            "each app registration it was uploaded to.")
    }
}
else {
    Get-StoreCertificate -StorePath $storePath -Subject $subjectName -Thumbprint $thumbprintHex |
        ForEach-Object { ConvertTo-CertificateInfo -Certificate $_ }
}
