<#
    .SYNOPSIS
    Retrieves the list of available Certificate Templates from a CA via EST or MS-WCCE.

    .PARAMETER ComputerName
    Specifies the Host Name or IP Address of the CA Server.
    If using SSL, this must match the CA Server's identity as specified in its SSL Server Certificate.

    .PARAMETER Port
    Specifies the TCP Port of the CA Server. Defaults to 443.

    .PARAMETER Protocol
    Specifies the Protocol to use for Template Discovery.
    Supported values are "EST" and "WCCE". Defaults to "EST".

    .PARAMETER Credential
    Optional: Credentials to use for the connection.

    .OUTPUTS
    PSCustomObject with Name, OID and SchemaVersion properties for each available Certificate Template.

    .EXAMPLE
    Get-CertificateTemplateList -ComputerName "ca.example.com"

    .EXAMPLE
    Get-CertificateTemplateList -ComputerName "ca.example.com" -Protocol WCCE

    .EXAMPLE
    Get-CertificateTemplateList -ComputerName "ca.example.com" -Credential (Get-Credential)
#>
Function Get-CertificateTemplateList {

    [cmdletbinding()]
    param(
        [Parameter(Mandatory=$True)]
        [String]
        $ComputerName,

        [Parameter(Mandatory=$False)]
        [ValidateRange(1,65535)]
        [Int]
        $Port = 443,

        [Parameter(Mandatory=$False)]
        [ValidateSet("EST","WCCE")]
        [String]
        $Protocol = "EST",

        [Parameter(Mandatory=$False)]
        [System.Management.Automation.PSCredential]
        $Credential
    )

    begin {

        # This hides the Status Indicators of the Invoke-WebRequest Calls later on
        $ProgressPreference = "SilentlyContinue"

    }

    process {

        Switch ($Protocol) {

            "EST" {

                <#
                RFC 7030 4.5
                The EST server SHOULD provide this operation for CAs that have
                EE certificates that contain the id-kp-cmcRA [RFC6402] extended key
                usage extension. EST servers MUST support the /csrattrs function.

                A request to /csrattrs MUST be an HTTP GET message.
                #>

                $Uri = "https://${ComputerName}:${Port}/.well-known/est/csrattrs"

                $Arguments = @{
                    Uri            = $Uri
                    UseBasicParsing = $True
                    Method         = "GET"
                }

                If ($Credential) {
                    $Arguments.Add("Credential", $Credential)
                }

                Try {
                    $Response = Invoke-WebRequest @Arguments
                }
                Catch {
                    Write-Error "Failed to connect to EST endpoint ${Uri}: $_"
                    return
                }

                If ($Response.StatusCode -ne 200) {
                    Write-Error "EST server returned status code $($Response.StatusCode). Expected 200."
                    return
                }

                <#
                RFC 7030 4.5.2
                The EST server response to a valid CSR Attributes request
                MUST include an HTTP 200 response code.
                The content-type is "application/csrattrs".
                #>

                If ($Response.Headers["Content-Type"] -notlike "*application/csrattrs*") {
                    Write-Warning "Unexpected Content-Type: $($Response.Headers["Content-Type"]). Continuing anyway."
                }

                # Decode the base64-encoded DER-encoded CSR attributes (SEQUENCE of OIDs)
                Try {
                    $Base64 = [System.Text.Encoding]::ASCII.GetString($Response.Content).Replace("`n", [String]::Empty).Trim()
                    $RawBytes = [Convert]::FromBase64String($Base64)
                }
                Catch {
                    Write-Error "Failed to decode CSR attributes response: $_"
                    return
                }

                <#
                Parse the ASN.1 SEQUENCE: walk the byte array looking for OID tags (0x06).
                This is a lightweight DER parser covering the CSR Attributes structure from RFC 7030.
                For a fully compliant parser, use a dedicated ASN.1 library.
                #>

                $Offset = 0

                # Helper: read a DER length field and return the length, advancing $Offset by ref
                Function Read-DerLength {
                    param([byte[]]$Bytes, [ref]$OffsetRef)
                    $First = $Bytes[$OffsetRef.Value]
                    $OffsetRef.Value++
                    If ($First -band 0x80) {
                        $LenOctets = $First -band 0x7F
                        $Len = 0
                        For ($i = 0; $i -lt $LenOctets; $i++) {
                            $Len = ($Len -shl 8) -bor $Bytes[$OffsetRef.Value]
                            $OffsetRef.Value++
                        }
                        return $Len
                    }
                    return [int]$First
                }

                # Skip outer SEQUENCE tag (0x30)
                If ($Offset -lt $RawBytes.Length -and $RawBytes[$Offset] -eq 0x30) {
                    $Offset++
                    $OffsetRef = [ref]$Offset
                    $null = Read-DerLength -Bytes $RawBytes -OffsetRef $OffsetRef
                    $Offset = $OffsetRef.Value
                }

                While ($Offset -lt $RawBytes.Length) {
                    $Tag = $RawBytes[$Offset]
                    $Offset++

                    If ($Offset -ge $RawBytes.Length) { break }

                    $OffsetRef = [ref]$Offset
                    $Len = Read-DerLength -Bytes $RawBytes -OffsetRef $OffsetRef
                    $Offset = $OffsetRef.Value

                    If ($Tag -eq 0x06 -and $Len -gt 0) {
                        # OID — decode the value octets to a dotted OID string
                        $OidBytes = $RawBytes[$Offset..($Offset + $Len - 1)]
                        $OidString = $Null

                        # First byte encodes the first two components: X.Y = byte / 40, byte % 40
                        $Components = [System.Collections.Generic.List[int]]::new()
                        $Components.Add([math]::Floor($OidBytes[0] / 40))
                        $Components.Add($OidBytes[0] % 40)

                        $Value = 0
                        For ($i = 1; $i -lt $OidBytes.Length; $i++) {
                            $Value = ($Value -shl 7) -bor ($OidBytes[$i] -band 0x7F)
                            If (-not ($OidBytes[$i] -band 0x80)) {
                                $Components.Add($Value)
                                $Value = 0
                            }
                        }

                        $OidString = [String]::Join(".", $Components)
                        $Oid = New-Object System.Security.Cryptography.Oid($OidString)

                        [PSCustomObject]@{
                            Name          = If ($Oid.FriendlyName) { $Oid.FriendlyName } Else { $OidString }
                            OID           = $OidString
                            SchemaVersion = $Null
                        }
                    }

                    $Offset += $Len
                }
            }

            "WCCE" {

                <#
                Uses the MS-XCEP protocol (GetPolicies SOAP call) to retrieve certificate
                templates from a Windows CA's enrollment policy endpoint.
                See Get-XCEPEnrollmentPolicy for the raw XML retrieval pattern.
                #>

                $Uri = "https://${ComputerName}:${Port}/ADPolicyProvider_CEP_Kerberos/service.svc/CEP/"

                $Headers = @{
                    "Content-Type" = "application/soap+xml; charset=utf-8"
                }

                $Body = "
                <s:Envelope xmlns:a=`"http://www.w3.org/2005/08/addressing`" xmlns:s=`"http://www.w3.org/2003/05/soap-envelope`">
                <s:Header>
                    <a:Action s:mustUnderstand=`"1`">http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPolicies</a:Action>
                    <a:MessageID>urn:uuid:$((New-Guid).Guid)</a:MessageID>
                    <a:To s:mustUnderstand=`"1`">$Uri</a:To>
                </s:Header>
                <s:Body>
                    <GetPolicies xmlns=`"http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy`">
                        <client>
                            <lastUpdate a:nil=`"true`" xmlns:a=`"http://www.w3.org/2001/XMLSchema-instance`"/>
                            <preferredLanguage>en-US</preferredLanguage>
                        </client>
                        <requestFilter>
                            <policyOIDs a:nil=`"true`" xmlns:a=`"http://www.w3.org/2001/XMLSchema-instance`"/>
                            <clientVersion>6</clientVersion>
                            <serverVersion>0</serverVersion>
                        </requestFilter>
                    </GetPolicies>
                </s:Body>
                </s:Envelope>"

                $Arguments = @{
                    Uri            = $Uri
                    UseBasicParsing = $True
                    Method         = "POST"
                    Body           = $Body
                    Headers        = $Headers
                }

                If ($Credential) {
                    $Arguments.Add("Credential", $Credential)
                }
                Else {
                    $Arguments.Add("UseDefaultCredentials", $True)
                }

                Try {
                    $Response = Invoke-WebRequest @Arguments
                }
                Catch {
                    Write-Error "Failed to connect to WCCE endpoint ${Uri}: $_"
                    return
                }

                If ($Response.StatusCode -ne 200) {
                    Write-Error "WCCE server returned status code $($Response.StatusCode). Expected 200."
                    return
                }

                # Parse the SOAP XML response for certificate template info
                [xml]$Xml = $Response.Content
                $NsManager = New-Object System.Xml.XmlNamespaceManager($Xml.NameTable)
                $NsManager.AddNamespace("ep", "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy")

                $PolicyNodes = $Xml.SelectNodes("//ep:policies/ep:policy", $NsManager)

                If ($PolicyNodes -and $PolicyNodes.Count -gt 0) {
                    ForEach ($Policy in $PolicyNodes) {
                        $NameNode    = $Policy.SelectSingleNode("ep:attributes/ep:commonName", $NsManager)
                        $OidNode     = $Policy.SelectSingleNode("ep:policyID", $NsManager)
                        $SchemaNode  = $Policy.SelectSingleNode("ep:attributes/ep:revision/ep:majorRevision", $NsManager)

                        [PSCustomObject]@{
                            Name          = If ($NameNode)    { $NameNode.InnerText }    Else { $Null }
                            OID           = If ($OidNode)     { $OidNode.InnerText }     Else { $Null }
                            SchemaVersion = If ($SchemaNode)  { $SchemaNode.InnerText }  Else { $Null }
                        }
                    }
                }
                Else {
                    Write-Warning "No certificate templates found in the WCCE response."
                }
            }
        }
    }
}
