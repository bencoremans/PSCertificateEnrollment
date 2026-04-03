<#
    .SYNOPSIS
    Reads and parses an existing Certificate Revocation List (CRL) from a file or URL.

    .DESCRIPTION
    Loads a DER-encoded or Base64-encoded CRL from a local file path or a CDP URL,
    and returns parsed CRL information including ThisUpdate, NextUpdate, issuer,
    and the list of revoked certificates.

    .PARAMETER Path
    Specifies the path to a local .crl file.

    .PARAMETER Url
    Specifies a URL (typically a CDP endpoint) to download the CRL from.

    .OUTPUTS
    PSCustomObject with properties: Issuer, ThisUpdate, NextUpdate, CrlNumber,
    RevokedCertificates, RawBytes, SignatureAlgorithm.

    .EXAMPLE
    Get-CertificateRevocationList -Path "C:\PKI\root.crl"

    .EXAMPLE
    Get-CertificateRevocationList -Url "http://pki.contoso.com/crl/contoso-ca.crl"
#>
function Get-CertificateRevocationList {

    [CmdletBinding(DefaultParameterSetName = "ByPath")]
    param(
        [Parameter(Mandatory = $True, ParameterSetName = "ByPath")]
        [ValidateNotNullOrEmpty()]
        [String]
        $Path,

        [Parameter(Mandatory = $True, ParameterSetName = "ByUrl")]
        [ValidateNotNullOrEmpty()]
        [String]
        $Url
    )

    process {

        try {

            # Load the CRL bytes
            if ($PSCmdlet.ParameterSetName -eq "ByPath") {

                if (-not (Test-Path -Path $Path)) {
                    Write-Error -Message "CRL file not found: $Path"
                    return
                }

                Write-Verbose -Message "Reading CRL from file: $Path"
                $CrlBytes = [System.IO.File]::ReadAllBytes($Path)
            }
            else {

                Write-Verbose -Message "Downloading CRL from URL: $Url"

                try {
                    $WebClient = New-Object System.Net.WebClient
                    $CrlBytes = $WebClient.DownloadData($Url)
                }
                catch {
                    Write-Error -Message "Failed to download CRL from $Url : $($_.Exception.Message)"
                    return
                }
                finally {
                    if ($WebClient) { $WebClient.Dispose() }
                }
            }

            Write-Verbose -Message "CRL loaded: $($CrlBytes.Length) bytes"

            # Use the CertEnroll COM API to decode the CRL
            $CrlParser = New-Object -ComObject "X509Enrollment.CX509CertificateRevocationList"

            # Decode the CRL
            # EncodingType: 6 = XCN_CRYPT_STRING_BASE64_ANY (auto-detect)
            $CrlBase64 = [Convert]::ToBase64String($CrlBytes)
            $CrlParser.InitializeDecode(
                $CrlBase64,
                1  # EncodingType: XCN_CRYPT_STRING_BASE64
            )

            # Extract CRL fields
            $Issuer = $CrlParser.Issuer
            $CrlThisUpdate = $CrlParser.ThisUpdate
            $CrlNextUpdate = $CrlParser.NextUpdate

            # Extract revoked certificate entries
            $RevokedCerts = @()
            $EntryCount = $CrlParser.CRLEntries.Count

            Write-Verbose -Message "CRL contains $EntryCount revoked certificate(s)"

            for ($i = 0; $i -lt $EntryCount; $i++) {

                $Entry = $CrlParser.CRLEntries.ItemByIndex($i)

                # Get serial number as hex
                $EntrySerialBase64 = $Entry.get_SerialNumber(1)  # XCN_CRYPT_STRING_BASE64
                $EntrySerialBytes = [Convert]::FromBase64String($EntrySerialBase64)
                $EntrySerialHex = ($EntrySerialBytes | ForEach-Object { $_.ToString("X2") }) -join ""

                # Map reason code back to string
                $ReasonNames = @{
                    0 = "Unspecified"
                    1 = "KeyCompromise"
                    2 = "CACompromise"
                    3 = "AffiliationChanged"
                    4 = "Superseded"
                    5 = "CessationOfOperation"
                    6 = "CertificateHold"
                }

                $ReasonCode = $Entry.RevocationReason
                $ReasonName = if ($ReasonNames.ContainsKey([int]$ReasonCode)) {
                    $ReasonNames[[int]$ReasonCode]
                } else {
                    "Unknown ($ReasonCode)"
                }

                $RevokedCerts += [PSCustomObject]@{
                    SerialNumber   = $EntrySerialHex
                    RevocationDate = $Entry.RevocationDate
                    Reason         = $ReasonName
                }
            }

            # Extract CRL Number from extensions if available
            $ParsedCrlNumber = $null
            $SigAlgorithm = $null

            try {
                $ExtCount = $CrlParser.X509Extensions.Count
                for ($i = 0; $i -lt $ExtCount; $i++) {
                    $Ext = $CrlParser.X509Extensions.ItemByIndex($i)
                    $ExtOid = $Ext.ObjectId.Value

                    # CRL Number OID: 2.5.29.20
                    if ($ExtOid -eq "2.5.29.20") {
                        $ExtBase64 = $Ext.get_RawData(1)
                        $ExtBytes = [Convert]::FromBase64String($ExtBase64)
                        # ASN.1 INTEGER: skip tag (02) and length byte(s)
                        if ($ExtBytes[0] -eq 0x02 -and $ExtBytes.Length -ge 3) {
                            $IntLen = $ExtBytes[1]
                            $IntValue = 0
                            for ($j = 2; $j -lt (2 + $IntLen); $j++) {
                                $IntValue = ($IntValue -shl 8) + $ExtBytes[$j]
                            }
                            $ParsedCrlNumber = $IntValue
                        }
                    }
                }
            }
            catch {
                Write-Verbose -Message "Could not parse CRL extensions: $($_.Exception.Message)"
            }

            try {
                $SigAlgorithm = $CrlParser.HashAlgorithm.FriendlyName
            }
            catch {
                Write-Verbose -Message "Could not retrieve signature algorithm"
            }

            # Build output object
            $Result = [PSCustomObject]@{
                Issuer              = $Issuer
                ThisUpdate          = $CrlThisUpdate
                NextUpdate          = $CrlNextUpdate
                CrlNumber           = $ParsedCrlNumber
                SignatureAlgorithm  = $SigAlgorithm
                RevokedCertificates = $RevokedCerts
                EntryCount          = $EntryCount
                RawBytes            = $CrlBytes
            }

            Write-Output $Result

        }
        catch {
            Write-Error -Message "Failed to parse CRL: $($_.Exception.Message)"
        }
        finally {
            if ($CrlParser) {
                try { [System.Runtime.InteropServices.Marshal]::ReleaseComObject($CrlParser) | Out-Null } catch {}
            }
        }
    }
}
