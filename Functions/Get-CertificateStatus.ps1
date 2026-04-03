<#
    .SYNOPSIS
    Returns the full status of a Certificate, including validity, expiry, chain 
    validation, and revocation information.

    .DESCRIPTION
    Performs a comprehensive status check on a given X509Certificate2 object.
    Builds the certificate chain online to validate trust and check revocation.
    Returns a PSCustomObject with all relevant status properties.

    .PARAMETER Certificate
    The Certificate to evaluate as an X509Certificate2 Data Type.

    .OUTPUTS
    A PSCustomObject with the following properties:
    - Certificate  : The X509Certificate2 object that was evaluated
    - Thumbprint   : SHA-1 thumbprint of the certificate
    - Subject      : Subject Distinguished Name
    - Issuer       : Issuer Distinguished Name
    - IsValid      : Boolean — True if the chain builds successfully and 
                     the certificate is within its validity period
    - IsExpired    : Boolean — True if the certificate's NotAfter is in the past
    - ExpiresInDays: Integer — Number of days until expiry (negative if expired)
    - ChainStatus  : Array of X509ChainStatus objects describing chain issues
    - IsRevoked    : Boolean — True if the chain indicates the certificate 
                     is revoked
#>

Function Get-CertificateStatus {

    [CmdletBinding()]
    param(
        [Parameter(
            Mandatory=$True,
            ValueFromPipeline=$True
            )]
        [ValidateNotNull()]
        [Security.Cryptography.X509Certificates.X509Certificate2]
        $Certificate
    )

    begin {}

    process {

        Write-Verbose -Message "Evaluating certificate status for: $($Certificate.Subject)"
        Write-Verbose -Message "Thumbprint: $($Certificate.Thumbprint)"

        $Chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain

        Try {

            # Online revocation check on the end certificate only
            $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
            $Chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::EndCertificateOnly

            $ChainBuilt = $Chain.Build($Certificate)
            $Now = [DateTime]::UtcNow

            # Calculate expiry
            $NotAfter     = $Certificate.NotAfter.ToUniversalTime()
            $IsExpired    = $Now -gt $NotAfter
            $ExpiresInDays = [int][Math]::Floor(($NotAfter - $Now).TotalDays)

            Write-Verbose -Message "NotAfter (UTC): $NotAfter"
            Write-Verbose -Message "ExpiresInDays: $ExpiresInDays"
            Write-Verbose -Message "IsExpired: $IsExpired"

            # Collect chain status entries
            $ChainStatusEntries = $Chain.ChainStatus

            # Determine revocation from chain status flags
            $IsRevoked = $False
            foreach ($ChainStatus in $ChainStatusEntries) {
                If ($ChainStatus.Status -band [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::Revoked) {
                    $IsRevoked = $True
                    Write-Verbose -Message "Certificate is REVOKED: $($ChainStatus.StatusInformation.Trim())"
                }
            }

            # IsValid: chain built cleanly AND certificate is within validity period
            $IsValid = $ChainBuilt -and (-not $IsExpired) -and (-not $IsRevoked)

            If (-not $ChainBuilt) {
                Write-Verbose -Message "Chain build failed. Status flags: $(($ChainStatusEntries | ForEach-Object { $_.Status }) -join ', ')"
            }

            [PSCustomObject]@{
                Certificate   = $Certificate
                Thumbprint    = $Certificate.Thumbprint
                Subject       = $Certificate.Subject
                Issuer        = $Certificate.Issuer
                IsValid       = $IsValid
                IsExpired     = $IsExpired
                ExpiresInDays = $ExpiresInDays
                ChainStatus   = $ChainStatusEntries
                IsRevoked     = $IsRevoked
            }
        }
        Catch {
            Write-Error -Message "Failed to evaluate certificate status for '$($Certificate.Subject)': $($PSItem.Exception.Message)"
        }
        Finally {
            $Chain.Dispose()
        }
    }

    end {}
}
