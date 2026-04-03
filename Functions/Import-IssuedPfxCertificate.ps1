<#
    .SYNOPSIS
    Imports a PFX certificate file into the local certificate store.

    .DESCRIPTION
    Imports a PFX (PKCS#12) file into the specified certificate store with improved error handling
    compared to the native Import-PfxCertificate cmdlet.
    Supports both CurrentUser and LocalMachine certificate stores.

    .PARAMETER Path
    Path to the PFX file to be imported.

    .PARAMETER Password
    Optional SecureString password if the PFX file is password-protected.

    .PARAMETER StoreLocation
    Certificate store location where the certificate will be imported.
    Valid values are 'CurrentUser' (default) or 'LocalMachine'.

    .PARAMETER StoreName
    Certificate store name within the specified StoreLocation.
    Default is 'My' (Personal certificates store).

    .OUTPUTS
    The imported Certificate as an X509Certificate2 Data Type.

    .EXAMPLE
    Import-IssuedPfxCertificate -Path "C:\Certificates\certificate.pfx"

    .EXAMPLE
    $Password = ConvertTo-SecureString -String "MyPassword" -AsPlainText -Force
    Import-IssuedPfxCertificate -Path "C:\Certificates\certificate.pfx" -Password $Password -StoreLocation LocalMachine

    .EXAMPLE
    Import-IssuedPfxCertificate -Path "C:\Certificates\certificate.pfx" -StoreLocation LocalMachine -StoreName "WebHosting"
#>

Function Import-IssuedPfxCertificate {

    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$True)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({Test-Path -Path $_})]
        [String]
        $Path,

        [Parameter(Mandatory=$False)]
        [System.Security.SecureString]
        $Password,

        [Parameter(Mandatory=$False)]
        [ValidateSet("CurrentUser", "LocalMachine")]
        [String]
        $StoreLocation = "CurrentUser",

        [Parameter(Mandatory=$False)]
        [ValidateNotNullOrEmpty()]
        [String]
        $StoreName = "My"
    )

    begin {}

    process {

        # Ensure elevation when accessing LocalMachine store
        If ($StoreLocation -eq "LocalMachine") {

            If (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
                Write-Error -Message "Importing certificates to the LocalMachine store requires elevation (Run as Administrator)."
                return
            }

        }

        Write-Verbose -Message "Importing PFX certificate from '$Path' to $StoreLocation\$StoreName store."

        Try {

            # Read the PFX file
            $PfxBytes = [System.IO.File]::ReadAllBytes($Path)

            # Create X509Certificate2 object with the PFX data
            $Certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2

            # Import with or without password
            If ($Password) {
                Write-Verbose -Message "Importing PFX with password protection."
                $Certificate.Import($PfxBytes, $Password, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet)
            }
            Else {
                Write-Verbose -Message "Importing PFX without password."
                $Certificate.Import($PfxBytes, [System.Security.SecureString]::new(), [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet)
            }

            # Open the certificate store
            $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, $StoreLocation)

            Try {

                $Store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)

                # Add the certificate to the store
                $Store.Add($Certificate)

                Write-Verbose -Message "Certificate with Thumbprint '$($Certificate.Thumbprint)' successfully imported to $StoreLocation\$StoreName."

            }
            Catch {
                Write-Error -Message "Failed to add certificate to store: $($PSItem.Exception.Message)"
                return
            }
            Finally {
                $Store.Close()
            }

            # Return the certificate from the store
            $ImportedCert = Get-ChildItem -Path "Cert:\$StoreLocation\$StoreName\$($Certificate.Thumbprint)"

            # Return the imported certificate
            $ImportedCert

        }
        Catch {
            Write-Error -Message "Failed to import PFX certificate: $($PSItem.Exception.Message)"
            return
        }

    }

    end {}

}
