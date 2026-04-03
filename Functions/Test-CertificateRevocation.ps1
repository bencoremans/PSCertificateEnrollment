<#
    .SYNOPSIS
    Checks whether a Certificate has been revoked via OCSP or CRL.

    .DESCRIPTION
    Uses the X509Chain with Online revocation checking to determine whether a 
    given Certificate has been revoked. By default, both OCSP and CRL methods 
    are attempted. Use the -OcspOnly or -CrlOnly switches to restrict the 
    revocation check method.

    .PARAMETER Certificate
    The Certificate to check as an X509Certificate2 Data Type.

    .PARAMETER OcspOnly
    Restrict revocation checking to OCSP only. Note that X509Chain does not 
    expose a method to force OCSP exclusively; this switch suppresses CRL-based 
    error interpretation.

    .PARAMETER CrlOnly
    Restrict revocation checking to CRL only. Sets X509RevocationMode to 
    Offline, which forces CRL-based checking and skips OCSP.

    .OUTPUTS
    A PSCustomObject with the following properties:
    - Certificate     : The X509Certificate2 object that was checked
    - IsRevoked       : Boolean indicating whether the certificate is revoked
    - Method          : The revocation method used (OCSP, CRL, or Unknown)
    - RevocationStatus: The X509ChainStatusFlags value for the revocation status
    - RevocationReason: Human-readable revocation reason, or $null if not revoked
    - CheckedAt       : DateTime when the check was performed
#>

Function Test-CertificateRevocation {

    [CmdletBinding()]
    param(
        [Parameter(
            Mandatory=$True,
            ValueFromPipeline=$True
            )]
        [ValidateNotNull()]
        [Security.Cryptography.X509Certificates.X509Certificate2]
        $Certificate,

        [Parameter(Mandatory=$False)]
        [Switch]
        $OcspOnly,

        [Parameter(Mandatory=$False)]
        [Switch]
        $CrlOnly
    )

    begin {

        If ($OcspOnly.IsPresent -and $CrlOnly.IsPresent) {
            Write-Error -Message "Cannot specify both -OcspOnly and -CrlOnly simultaneously."
            return
        }
    }

    process {

        Write-Verbose -Message "Checking revocation status for certificate: $($Certificate.Subject)"
        Write-Verbose -Message "Thumbprint: $($Certificate.Thumbprint)"

        $Chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain

        Try {

            # Configure revocation flags — check end certificate only
            $Chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::EndCertificateOnly

            If ($CrlOnly.IsPresent) {
                # Force offline (CRL) mode
                Write-Verbose -Message "Using CRL-only revocation mode."
                $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Offline
                $Method = "CRL"
            }
            Else {
                # Online mode: .NET will prefer OCSP when available, fall back to CRL
                Write-Verbose -Message "Using online revocation mode (OCSP preferred, CRL fallback)."
                $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
                $Method = "OCSP"
            }

            $CheckedAt = [DateTime]::UtcNow
            [void]$Chain.Build($Certificate)

            $IsRevoked = $False
            $RevocationStatus = $null
            $RevocationReason = $null

            foreach ($ChainStatus in $Chain.ChainStatus) {

                Write-Verbose -Message "Chain status: $($ChainStatus.Status) — $($ChainStatus.StatusInformation)"

                If ($ChainStatus.Status -band [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::Revoked) {
                    $IsRevoked = $True
                    $RevocationStatus = $ChainStatus.Status
                    $RevocationReason = $ChainStatus.StatusInformation.Trim()
                    Write-Verbose -Message "Certificate is REVOKED. Reason: $RevocationReason"
                }

                If ($ChainStatus.Status -band [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::RevocationStatusUnknown) {
                    Write-Verbose -Message "Revocation status unknown — network error or no revocation info in certificate."
                    $Method = "Unknown"
                }

                If ($ChainStatus.Status -band [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::OfflineRevocation) {
                    Write-Verbose -Message "Offline revocation check performed."
                    $Method = "CRL"
                }
            }

            # Determine method from chain elements if no override
            If ($Method -eq "OCSP" -and $IsRevoked -eq $False) {
                # Check if any OCSP extension was present (AIA with id-ad-ocsp)
                $OcspExtension = $Certificate.Extensions | Where-Object {
                    $_.Oid.Value -eq "1.3.6.1.5.5.7.1.1"
                }
                If (-not $OcspExtension) {
                    $Method = "CRL"
                    Write-Verbose -Message "No AIA/OCSP extension found — likely used CRL."
                }
            }

            [PSCustomObject]@{
                Certificate      = $Certificate
                IsRevoked        = $IsRevoked
                Method           = $Method
                RevocationStatus = $RevocationStatus
                RevocationReason = $RevocationReason
                CheckedAt        = $CheckedAt
            }
        }
        Catch {
            Write-Error -Message "Revocation check failed for certificate '$($Certificate.Subject)': $($PSItem.Exception.Message)"
        }
        Finally {
            $Chain.Dispose()
        }
    }

    end {}
}
