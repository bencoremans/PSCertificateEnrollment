<#
    .SYNOPSIS
    Exports an X509Certificate2 object to a PFX file.

    .DESCRIPTION
    Exports a Certificate with its private key (if available) to a PFX (PKCS#12) file.
    The PFX file can optionally be protected with a password.

    .PARAMETER Certificate
    The Certificate to be exported as an X509Certificate2 Data Type.

    .PARAMETER Path
    Path where the PFX file should be saved.

    .PARAMETER Password
    Optional SecureString password to protect the PFX file.
    If not provided, the PFX will be created without password protection.

    .OUTPUTS
    None. The function writes the PFX file to disk.

    .EXAMPLE
    $Cert = Get-ChildItem -Path "Cert:\CurrentUser\My\<thumbprint>"
    Export-CertificateToPfx -Certificate $Cert -Path "C:\Certificates\exported.pfx"

    .EXAMPLE
    $Cert = Get-ChildItem -Path "Cert:\CurrentUser\My\<thumbprint>"
    $Password = ConvertTo-SecureString -String "MyPassword" -AsPlainText -Force
    Export-CertificateToPfx -Certificate $Cert -Path "C:\Certificates\exported.pfx" -Password $Password
#>

Function Export-CertificateToPfx {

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
        $Path,

        [Parameter(Mandatory=$False)]
        [System.Security.SecureString]
        $Password
    )

    begin {}

    process {

        Write-Verbose -Message "Exporting Certificate with Thumbprint '$($Certificate.Thumbprint)' to PFX file."

        Try {

            # Determine if the certificate has a private key
            If (-not $Certificate.HasPrivateKey) {
                Write-Warning -Message "Certificate does not contain a private key. Exporting public key only."
            }

            # Export the certificate with or without password
            If ($Password) {
                Write-Verbose -Message "Exporting with password protection."
                $PfxBytes = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $Password)
            }
            Else {
                Write-Verbose -Message "Exporting without password protection."
                $PfxBytes = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx)
            }

            # Write the PFX bytes to file
            [System.IO.File]::WriteAllBytes($Path, $PfxBytes)

            Write-Verbose -Message "Certificate successfully exported to '$Path'."

        }
        Catch {
            Write-Error -Message "Failed to export Certificate to PFX: $($PSItem.Exception.Message)"
            return
        }

    }

    end {}

}
