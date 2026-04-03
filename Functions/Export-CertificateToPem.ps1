<#
    .SYNOPSIS
    Exports an X509Certificate2 object to a PEM file.

    .DESCRIPTION
    Exports a Certificate to PEM format (Base64-encoded DER with appropriate headers).
    If the Certificate contains a private key, it will also be exported as PKCS#8 PEM format
    in a separate section within the same file.

    .PARAMETER Certificate
    The Certificate to be exported as an X509Certificate2 Data Type.

    .PARAMETER Path
    Path where the PEM file should be saved.

    .OUTPUTS
    None. The function writes the PEM file to disk.

    .EXAMPLE
    $Cert = Get-ChildItem -Path "Cert:\CurrentUser\My\<thumbprint>"
    Export-CertificateToPem -Certificate $Cert -Path "C:\Certificates\certificate.pem"

    .EXAMPLE
    $Cert = Get-ChildItem -Path "Cert:\CurrentUser\My\<thumbprint>"
    $Cert | Export-CertificateToPem -Path "C:\Certificates\certificate.pem"
#>

Function Export-CertificateToPem {

    [CmdletBinding()]
    param(
        [Parameter(
            Mandatory=$True,
            ValueFromPipeline=$True
        )]
        [ValidateNotNull()]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]
        $Certificate,

        [Parameter(Mandatory=$True)]
        [ValidateNotNullOrEmpty()]
        [String]
        $Path
    )

    begin {}

    process {

        Write-Verbose -Message "Exporting Certificate with Thumbprint '$($Certificate.Thumbprint)' to PEM file."

        Try {

            $PemContent = ""

            # Export certificate in PEM format
            $CertDer = $Certificate.RawData
            $CertBase64 = [Convert]::ToBase64String($CertDer, [System.Base64FormattingOptions]::InsertLineBreaks)
            $PemContent += "-----BEGIN CERTIFICATE-----`n"
            $PemContent += $CertBase64
            $PemContent += "`n-----END CERTIFICATE-----`n"

            # If certificate has a private key, export it as PKCS#8 PEM
            If ($Certificate.HasPrivateKey) {

                Write-Verbose -Message "Certificate contains a private key. Exporting as PKCS#8."

                Try {
                    # Get the private key
                    $PrivateKey = $Certificate.PrivateKey

                    # For RSA keys
                    If ($PrivateKey -is [System.Security.Cryptography.RSA]) {
                        $KeyBytes = $PrivateKey.ExportPkcs8PrivateKey()
                    }
                    # For ECDSA keys
                    ElseIf ($PrivateKey -is [System.Security.Cryptography.ECDsa]) {
                        $KeyBytes = $PrivateKey.ExportPkcs8PrivateKey()
                    }
                    Else {
                        Write-Warning -Message "Private key type is not supported for PEM export. Only certificate will be exported."
                        $KeyBytes = $null
                    }

                    If ($KeyBytes) {
                        $KeyBase64 = [Convert]::ToBase64String($KeyBytes, [System.Base64FormattingOptions]::InsertLineBreaks)
                        $PemContent += "`n-----BEGIN PRIVATE KEY-----`n"
                        $PemContent += $KeyBase64
                        $PemContent += "`n-----END PRIVATE KEY-----`n"
                    }

                }
                Catch {
                    Write-Warning -Message "Failed to export private key: $($PSItem.Exception.Message). Only certificate will be exported."
                }

            }

            # Write PEM content to file
            [System.IO.File]::WriteAllText($Path, $PemContent, [System.Text.Encoding]::UTF8)

            Write-Verbose -Message "Certificate successfully exported to PEM format at '$Path'."

        }
        Catch {
            Write-Error -Message "Failed to export Certificate to PEM: $($PSItem.Exception.Message)"
            return
        }

    }

    end {}

}
