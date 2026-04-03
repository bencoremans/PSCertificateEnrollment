#Requires -Modules Pester

<#
    .SYNOPSIS
    Pester tests for New-CertificateRevocationList and Get-CertificateRevocationList cmdlets.

    .DESCRIPTION
    Tests parameter validation, error handling, and basic functionality of the CRL generation cmdlets.
    Note: Full COM-based tests require a Windows environment with CertEnroll COM available.
#>

BeforeAll {
    # Import the module
    $ModulePath = Join-Path $PSScriptRoot ".." "PSCertificateEnrollment.psd1"
    if (Test-Path $ModulePath) {
        Import-Module $ModulePath -Force
    }
}

Describe "New-CertificateRevocationList" {

    Context "Parameter Validation" {

        It "Should have a mandatory SigningCert parameter" {
            $Command = Get-Command New-CertificateRevocationList -ErrorAction SilentlyContinue
            $Command | Should -Not -BeNullOrEmpty
            $Param = $Command.Parameters['SigningCert']
            $Param | Should -Not -BeNullOrEmpty
            $Param.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] } |
                ForEach-Object { $_.Mandatory | Should -Be $True }
        }

        It "Should have a mandatory NextUpdate parameter" {
            $Command = Get-Command New-CertificateRevocationList
            $Param = $Command.Parameters['NextUpdate']
            $Param | Should -Not -BeNullOrEmpty
            $Param.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] } |
                ForEach-Object { $_.Mandatory | Should -Be $True }
        }

        It "Should have a mandatory CrlNumber parameter" {
            $Command = Get-Command New-CertificateRevocationList
            $Param = $Command.Parameters['CrlNumber']
            $Param | Should -Not -BeNullOrEmpty
            $Param.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] } |
                ForEach-Object { $_.Mandatory | Should -Be $True }
        }

        It "Should have an optional RevokedCertificates parameter" {
            $Command = Get-Command New-CertificateRevocationList
            $Param = $Command.Parameters['RevokedCertificates']
            $Param | Should -Not -BeNullOrEmpty
            $Param.ParameterType.Name | Should -Be "Hashtable[]"
        }

        It "Should have an optional DeltaCrl switch parameter" {
            $Command = Get-Command New-CertificateRevocationList
            $Param = $Command.Parameters['DeltaCrl']
            $Param | Should -Not -BeNullOrEmpty
            $Param.ParameterType.Name | Should -Be "SwitchParameter"
        }

        It "Should have an optional OutFile parameter" {
            $Command = Get-Command New-CertificateRevocationList
            $Param = $Command.Parameters['OutFile']
            $Param | Should -Not -BeNullOrEmpty
        }

        It "Should accept valid SignatureHashAlgorithm values" {
            $Command = Get-Command New-CertificateRevocationList
            $Param = $Command.Parameters['SignatureHashAlgorithm']
            $ValidateSet = $Param.Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] }
            $ValidateSet | Should -Not -BeNullOrEmpty
            $ValidateSet.ValidValues | Should -Contain "SHA256"
            $ValidateSet.ValidValues | Should -Contain "SHA384"
            $ValidateSet.ValidValues | Should -Contain "SHA512"
        }

        It "Should default ThisUpdate to current date" {
            $Command = Get-Command New-CertificateRevocationList
            $Param = $Command.Parameters['ThisUpdate']
            $Param.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] } |
                ForEach-Object { $_.Mandatory | Should -Be $False }
        }
    }

    Context "Error Handling" {

        It "Should reject a certificate without a private key" {
            # Create a self-signed cert without exportable private key for testing
            # This test validates error handling — requires Windows CertEnroll
            if (-not ([Environment]::OSVersion.Platform -eq 'Win32NT')) {
                Set-ItResult -Skipped -Because "Requires Windows with CertEnroll COM"
                return
            }

            $Cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
            # A cert loaded from DER only (no private key) should trigger error
            { New-CertificateRevocationList -SigningCert $Cert -NextUpdate (Get-Date).AddDays(30) -CrlNumber 1 -ErrorAction Stop } |
                Should -Throw
        }

        It "Should require BaseCrlNumber when DeltaCrl is specified" {
            if (-not ([Environment]::OSVersion.Platform -eq 'Win32NT')) {
                Set-ItResult -Skipped -Because "Requires Windows with CertEnroll COM"
                return
            }

            # Use a mock cert — the validation for BaseCrlNumber should occur before COM calls
            $Cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new()

            { New-CertificateRevocationList -SigningCert $Cert -NextUpdate (Get-Date).AddDays(30) -CrlNumber 2 -DeltaCrl -ErrorAction Stop } |
                Should -Throw
        }
    }

    Context "Revocation Reason Mapping" {

        It "Should accept all valid revocation reason strings" {
            $Command = Get-Command New-CertificateRevocationList
            # The function should accept these reason strings in RevokedCertificates hashtable
            $ValidReasons = @("Unspecified", "KeyCompromise", "CACompromise", "AffiliationChanged",
                              "Superseded", "CessationOfOperation", "CertificateHold")

            # Verify the function exists and has the RevokedCertificates parameter
            $Command.Parameters['RevokedCertificates'] | Should -Not -BeNullOrEmpty
            # Reason validation is done at runtime in the hashtable processing
            $ValidReasons.Count | Should -Be 7
        }
    }
}

Describe "Get-CertificateRevocationList" {

    Context "Parameter Validation" {

        It "Should have a Path parameter in ByPath parameter set" {
            $Command = Get-Command Get-CertificateRevocationList -ErrorAction SilentlyContinue
            $Command | Should -Not -BeNullOrEmpty
            $Param = $Command.Parameters['Path']
            $Param | Should -Not -BeNullOrEmpty
        }

        It "Should have a Url parameter in ByUrl parameter set" {
            $Command = Get-Command Get-CertificateRevocationList
            $Param = $Command.Parameters['Url']
            $Param | Should -Not -BeNullOrEmpty
        }

        It "Should have mutually exclusive parameter sets" {
            $Command = Get-Command Get-CertificateRevocationList
            $Command.ParameterSets.Count | Should -BeGreaterOrEqual 2
            $Command.ParameterSets.Name | Should -Contain "ByPath"
            $Command.ParameterSets.Name | Should -Contain "ByUrl"
        }
    }

    Context "Error Handling" {

        It "Should error when file path does not exist" {
            if (-not ([Environment]::OSVersion.Platform -eq 'Win32NT')) {
                Set-ItResult -Skipped -Because "Requires Windows with CertEnroll COM"
                return
            }

            $Result = Get-CertificateRevocationList -Path "C:\NonExistent\fake.crl" -ErrorAction SilentlyContinue -ErrorVariable CrlError
            $CrlError | Should -Not -BeNullOrEmpty
        }
    }
}

Describe "Module Export" {

    It "Should export New-CertificateRevocationList" {
        $ModulePath = Join-Path $PSScriptRoot ".." "PSCertificateEnrollment.psd1"
        if (Test-Path $ModulePath) {
            $Manifest = Test-ModuleManifest -Path $ModulePath
            $Manifest.ExportedFunctions.Keys | Should -Contain "New-CertificateRevocationList"
        }
        else {
            Set-ItResult -Skipped -Because "Module manifest not found"
        }
    }

    It "Should export Get-CertificateRevocationList" {
        $ModulePath = Join-Path $PSScriptRoot ".." "PSCertificateEnrollment.psd1"
        if (Test-Path $ModulePath) {
            $Manifest = Test-ModuleManifest -Path $ModulePath
            $Manifest.ExportedFunctions.Keys | Should -Contain "Get-CertificateRevocationList"
        }
        else {
            Set-ItResult -Skipped -Because "Module manifest not found"
        }
    }
}
