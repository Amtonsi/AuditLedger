param([Parameter(Mandatory)][string]$Evidence, [string]$Source, [switch]$AuditOnly,
    [ValidateSet('html', 'pdf', 'json')][string]$Format = 'html', [string]$Preview)

$ErrorActionPreference = 'Stop'
$program = Join-Path $env:ProgramFiles 'AuditLedger'
$data = Join-Path $env:ProgramData 'AuditLedger'
$python = Join-Path $program 'python\python.exe'
$runtime = Join-Path $program 'runtime.py'
$backup = Join-Path $Evidence 'laptop-database.age'
$log = Join-Path $Evidence 'administrative-verification.log'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)

function Write-Step([string]$Message) {
    Add-Content -LiteralPath $log -Value ("{0:o} {1}" -f [DateTimeOffset]::Now, $Message) -Encoding utf8
}

try {
    $token = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $token.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The current Windows token is not elevated.'
    }
    if ((Invoke-RestMethod 'http://127.0.0.1:8080/readyz' -TimeoutSec 5).status -ne 'ready') {
        throw 'The installed server did not report readiness.'
    }
    if ($Source) {
        $verify = Join-Path $Source 'scripts\acceptance\windows-laptop.py'
        $python = Join-Path $Source '.venv\Scripts\python.exe'
        if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
            throw 'The locked workspace Python environment is required when -Source is set.'
        }
        Write-Step 'Using the workspace Python environment with the installed instance configuration.'
    }
    if (-not $AuditOnly) {
        Write-Step 'Started the shipped encrypted PostgreSQL backup command.'
        if ($Source) {
            & $python $verify backup $Source $program $data $Evidence
        } else {
            & $python $runtime cli $data backup-encrypted $backup --pg-bin (Join-Path $program 'postgres\bin')
        }
        if ($LASTEXITCODE -ne 0) { throw "Backup returned $LASTEXITCODE." }
        $reader = [IO.File]::OpenRead($backup)
        try {
            $header = [byte[]]::new(21)
            if ($reader.Read($header, 0, $header.Length) -ne 21 -or
                [Text.Encoding]::ASCII.GetString($header) -ne 'age-encryption.org/v1') {
                throw 'Expected an age-encrypted backup.'
            }
        } finally { $reader.Dispose() }
        [pscustomobject]@{ bytes = (Get-Item -LiteralPath $backup).Length; sha256 = (Get-FileHash -LiteralPath $backup).Hash } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Evidence 'backup-proof.json') -Encoding utf8
        Write-Step 'The age-encrypted backup is present and its SHA-256 was recorded.'
    }
    if ($Source) {
        & $python $verify audit $Source $program $data $Evidence $Format
        if ($LASTEXITCODE -ne 0) { throw "Full laptop audit returned $LASTEXITCODE." }
        Write-Step 'The Windows host audit completed using the installed catalogs.'
        if ($Preview) {
            $identity = Join-Path $data 'admin\reports.agekey'
            & (Join-Path $program 'age\age.exe') --decrypt -i $identity -o $Preview (Join-Path $Evidence "laptop-audit.$Format.age")
            if ($LASTEXITCODE -ne 0) { throw "Report decryption returned $LASTEXITCODE." }
            Write-Step 'Verified and decrypted the report into the operator''s local preview directory.'
        }
    }
} catch {
    Write-Step ('FAILED: ' + $_.Exception.Message)
    exit 1
}
