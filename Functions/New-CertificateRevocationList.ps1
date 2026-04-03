<#
    .SYNOPSIS
    Creates a new Certificate Revocation List (CRL) signed by the specified CA certificate.

    .DESCRIPTION
    Uses the IX509CertificateRevocationList COM interface (CertEnroll) to generate
    a DER-encoded CRL. Supports both base CRLs and delta CRLs.

    .PARAMETER SigningCert
    Specifies the CA Certificate (X509Certificate2) used to sign the CRL.
    The certificate must have a private key available and the keyCertSign/cRLSign key usage.

    .PARAMETER RevokedCertificates
    Specifies an array of hashtables describing the revoked certificates.
    Each hashtable must contain:
        - SerialNumber [string]: The hex-encoded serial number of the revoked certificate.
        - RevocationDate [DateTime]: The date when the certificate was revoked.
        - Reason [string]: The revocation reason (KeyCompromise, CACompromise, AffiliationChanged,
          Superseded, CessationOfOperation, CertificateHold, Unspecified). Defaults to Unspecified.

    .PARAMETER ThisUpdate
    Specifies the ThisUpdate (effective date) of the CRL.
    Defaults to the current date and time.

    .PARAMETER NextUpdate
    Specifies the NextUpdate (expiration date) of the CRL.
    This parameter is mandatory.

    .PARAMETER CrlNumber
    Specifies the CRL sequence number. This parameter is mandatory.

    .PARAMETER DeltaCrl
    If specified, generates a delta CRL instead of a base CRL.
    A delta CRL contains only changes since the last base CRL.

    .PARAMETER BaseCrlNumber
    Specifies the base CRL number that this delta CRL references.
    Required when -DeltaCrl is specified.

    .PARAMETER SignatureHashAlgorithm
    Specifies the hash algorithm used to sign the CRL.
    Defaults to SHA256.

    .PARAMETER OutFile
    Specifies a file path to write the DER-encoded CRL to.
    If not specified, the CRL bytes are returned as output.

    .OUTPUTS
    System.Byte[] — DER-encoded CRL bytes (when -OutFile is not specified).

    .EXAMPLE
    $ca = Get-Item Cert:\LocalMachine\My\<thumbprint>
    $revoked = @(
        @{ SerialNumber = "01A2B3"; RevocationDate = (Get-Date).AddDays(-30); Reason = "KeyCompromise" }
    )
    New-CertificateRevocationList -SigningCert $ca -RevokedCertificates $revoked -NextUpdate (Get-Date).AddDays(30) -CrlNumber 1

    .EXAMPLE
    New-CertificateRevocationList -SigningCert $ca -NextUpdate (Get-Date).AddDays(7) -CrlNumber 5 -DeltaCrl -BaseCrlNumber 4
#>
function New-CertificateRevocationList {

    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $True)]
        [ValidateNotNull()]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]
        $SigningCert,

        [Parameter(Mandatory = $False)]
        [Hashtable[]]
        $RevokedCertificates,

        [Parameter(Mandatory = $False)]
        [DateTime]
        $ThisUpdate = (Get-Date),

        [Parameter(Mandatory = $True)]
        [DateTime]
        $NextUpdate,

        [Parameter(Mandatory = $True)]
        [Int]
        $CrlNumber,

        [Parameter(Mandatory = $False)]
        [Switch]
        $DeltaCrl,

        [Parameter(Mandatory = $False)]
        [Int]
        $BaseCrlNumber,

        [Parameter(Mandatory = $False)]
        [ValidateSet("SHA256", "SHA384", "SHA512", "SHA1")]
        [String]
        $SignatureHashAlgorithm = "SHA256",

        [Parameter(Mandatory = $False)]
        [String]
        $OutFile
    )

    process {

        # Validate that the signing certificate has a private key
        if (-not $SigningCert.HasPrivateKey) {
            Write-Error -Message "The signing certificate must have an accessible private key."
            return
        }

        Write-Verbose -Message "Creating CRL signed by: $($SigningCert.Subject)"
        Write-Verbose -Message "CRL Number: $CrlNumber | ThisUpdate: $ThisUpdate | NextUpdate: $NextUpdate"

        if ($DeltaCrl.IsPresent) {
            Write-Verbose -Message "Generating Delta CRL (BaseCrlNumber: $BaseCrlNumber)"
            if (-not $PSBoundParameters.ContainsKey('BaseCrlNumber')) {
                Write-Error -Message "The -BaseCrlNumber parameter is required when generating a Delta CRL."
                return
            }
        }

        # Map revocation reason strings to CRLReason enum values
        $ReasonMap = @{
            "Unspecified"          = 0
            "KeyCompromise"        = 1
            "CACompromise"         = 2
            "AffiliationChanged"   = 3
            "Superseded"           = 4
            "CessationOfOperation" = 5
            "CertificateHold"      = 6
        }

        try {

            # Create the CRL COM object
            # IX509CertificateRevocationList interface from CertEnroll
            $Crl = New-Object -ComObject "X509Enrollment.CX509CertificateRevocationList"

            # Initialize the CRL with the signing certificate context
            # We need to create a signer from the signing certificate
            $SignerCert = New-Object -ComObject "X509Enrollment.CSignerCertificate"

            # Initialize the signer certificate
            # Determine if the cert is in machine or user store
            $MachineContext = $False
            $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", "LocalMachine")
            $Store.Open("ReadOnly")
            if ($Store.Certificates | Where-Object { $_.Thumbprint -eq $SigningCert.Thumbprint }) {
                $MachineContext = $True
            }
            $Store.Close()

            Write-Verbose -Message "Certificate store context: $(if ($MachineContext) { 'Machine' } else { 'User' })"

            # Export the signing cert to base64 for the COM API
            $SigningCertBase64 = [Convert]::ToBase64String($SigningCert.RawData)

            # Initialize signer: PrivateKeyFlag, MachineContext, EncodingType, CertString
            # EncodingType: 1 = XCN_CRYPT_STRING_BASE64
            $SignerCert.Initialize(
                $MachineContext,  # MachineContext
                0,                # VerifyType: VerifyNone
                1,                # EncodingType: XCN_CRYPT_STRING_BASE64
                $SigningCertBase64 # Certificate as base64
            )

            $Crl.InitializeDecode(
                "",
                0  # Not decoding, but need to initialize
            ) 2>$null

            # Alternative approach: Build CRL from scratch using IX509CertificateRevocationList
            # Re-create fresh
            [System.Runtime.InteropServices.Marshal]::ReleaseComObject($Crl) | Out-Null
            $Crl = New-Object -ComObject "X509Enrollment.CX509CertificateRevocationList"

            # Set the signing certificate on the CRL
            $Crl.SignerCertificate = $SignerCert

            # Set the hash algorithm for signing
            $HashAlgOid = New-Object -ComObject "X509Enrollment.CObjectId"
            $HashAlgOid.InitializeFromAlgorithmName(
                0,  # ObjectIdGroupId: XCN_CRYPT_ANY_GROUP_ID
                0,  # ObjectIdPublicKeyFlags: XCN_CRYPT_OID_INFO_PUBKEY_ANY
                0,  # AlgorithmFlags: AlgorithmFlagsNone
                $SignatureHashAlgorithm
            )
            $Crl.HashAlgorithm = $HashAlgOid

            # Set ThisUpdate and NextUpdate
            $Crl.ThisUpdate = $ThisUpdate
            $Crl.NextUpdate = $NextUpdate

            # Set CRL Number extension
            $CrlNumberExtension = New-Object -ComObject "X509Enrollment.CX509Extension"
            # CRL Number OID: 2.5.29.20
            $CrlNumberOid = New-Object -ComObject "X509Enrollment.CObjectId"
            $CrlNumberOid.InitializeFromValue("2.5.29.20")

            # Encode CRL number as ASN.1 INTEGER
            $CrlNumberHex = "{0:X2}" -f $CrlNumber
            if ($CrlNumberHex.Length % 2) { $CrlNumberHex = "0" + $CrlNumberHex }
            $CrlNumberBytes = ($CrlNumberHex -split '(.{2})' | Where-Object { $_ }) | ForEach-Object { [Convert]::ToByte($_, 16) }
            # ASN.1 INTEGER: tag 02, length, value
            $Asn1Integer = @(0x02, $CrlNumberBytes.Length) + $CrlNumberBytes
            $CrlNumberBase64 = [Convert]::ToBase64String([byte[]]$Asn1Integer)

            $CrlNumberExtension.Initialize(
                $CrlNumberOid,
                1,  # EncodingType: XCN_CRYPT_STRING_BASE64
                $CrlNumberBase64
            )
            $Crl.X509Extensions.Add($CrlNumberExtension)

            Write-Verbose -Message "Added CRL Number extension: $CrlNumber"

            # If Delta CRL, add the Delta CRL Indicator extension (OID 2.5.29.27)
            if ($DeltaCrl.IsPresent) {

                $DeltaCrlExtension = New-Object -ComObject "X509Enrollment.CX509Extension"
                $DeltaCrlOid = New-Object -ComObject "X509Enrollment.CObjectId"
                $DeltaCrlOid.InitializeFromValue("2.5.29.27")

                # Encode base CRL number as ASN.1 INTEGER
                $BaseCrlHex = "{0:X2}" -f $BaseCrlNumber
                if ($BaseCrlHex.Length % 2) { $BaseCrlHex = "0" + $BaseCrlHex }
                $BaseCrlBytes = ($BaseCrlHex -split '(.{2})' | Where-Object { $_ }) | ForEach-Object { [Convert]::ToByte($_, 16) }
                $BaseCrlAsn1 = @(0x02, $BaseCrlBytes.Length) + $BaseCrlBytes
                $BaseCrlBase64 = [Convert]::ToBase64String([byte[]]$BaseCrlAsn1)

                $DeltaCrlExtension.Initialize(
                    $DeltaCrlOid,
                    1,  # EncodingType: XCN_CRYPT_STRING_BASE64
                    $BaseCrlBase64
                )
                $DeltaCrlExtension.Critical = $True
                $Crl.X509Extensions.Add($DeltaCrlExtension)

                Write-Verbose -Message "Added Delta CRL Indicator extension (BaseCRL: $BaseCrlNumber)"
            }

            # Add revoked certificates
            if ($RevokedCertificates) {

                Write-Verbose -Message "Adding $($RevokedCertificates.Count) revoked certificate(s) to the CRL"

                foreach ($Entry in $RevokedCertificates) {

                    if (-not $Entry.SerialNumber) {
                        Write-Warning -Message "Skipping entry without SerialNumber"
                        continue
                    }

                    $RevokedEntry = New-Object -ComObject "X509Enrollment.CX509CertificateRevocationListEntry"

                    # Normalize serial number (ensure even length hex string)
                    $SerialHex = $Entry.SerialNumber -replace '[^0-9a-fA-F]', ''
                    if ($SerialHex.Length % 2) { $SerialHex = "0" + $SerialHex }

                    # Convert serial number to base64
                    $SerialBytes = ($SerialHex -split '(.{2})' | Where-Object { $_ }) | ForEach-Object { [Convert]::ToByte($_, 16) }
                    $SerialBase64 = [Convert]::ToBase64String($SerialBytes)

                    # Get revocation date
                    $RevDate = if ($Entry.RevocationDate) { $Entry.RevocationDate } else { Get-Date }

                    # Get revocation reason
                    $ReasonCode = 0  # Unspecified
                    if ($Entry.Reason -and $ReasonMap.ContainsKey($Entry.Reason)) {
                        $ReasonCode = $ReasonMap[$Entry.Reason]
                    }

                    # Initialize the revocation list entry
                    # Parameters: SerialNumber (base64), RevocationDate, RevocationReason, EncodingType
                    $RevokedEntry.Initialize(
                        1,              # EncodingType: XCN_CRYPT_STRING_BASE64
                        $SerialBase64,  # Serial number as base64
                        $RevDate,       # Revocation date
                        $ReasonCode     # CRL reason code
                    )

                    $Crl.AddCRLEntry($RevokedEntry)

                    Write-Verbose -Message "Added revoked cert: Serial=$SerialHex, Date=$RevDate, Reason=$($Entry.Reason ?? 'Unspecified')"
                }
            }
            else {
                Write-Verbose -Message "No revoked certificates specified — generating empty CRL"
            }

            # Encode (sign) the CRL
            Write-Verbose -Message "Signing CRL with algorithm: $SignatureHashAlgorithm"
            $Crl.Encode()

            # Get the encoded CRL (DER format)
            # EncodingType 1 = XCN_CRYPT_STRING_BASE64
            $CrlBase64 = $Crl.get_RawData(1)
            $CrlBytes = [Convert]::FromBase64String($CrlBase64)

            Write-Verbose -Message "CRL generated successfully ($($CrlBytes.Length) bytes)"

            # Output: write to file or return bytes
            if ($OutFile) {
                Write-Verbose -Message "Writing CRL to: $OutFile"
                [System.IO.File]::WriteAllBytes($OutFile, $CrlBytes)
                Write-Output "CRL written to $OutFile ($($CrlBytes.Length) bytes)"
            }
            else {
                Write-Output $CrlBytes
            }

        }
        catch {
            Write-Error -Message "Failed to create CRL: $($_.Exception.Message)"
        }
        finally {
            # Clean up COM objects
            $ComObjects = @($Crl, $SignerCert, $HashAlgOid, $CrlNumberOid, $CrlNumberExtension, $DeltaCrlOid, $DeltaCrlExtension)
            foreach ($Obj in $ComObjects) {
                if ($Obj) {
                    try { [System.Runtime.InteropServices.Marshal]::ReleaseComObject($Obj) | Out-Null } catch {}
                }
            }
        }
    }
}
