param([Parameter(Mandatory)][string]$Workspace)

$ErrorActionPreference = 'Stop'
$null = New-Item -ItemType Directory -Path $Workspace
$owned = Join-Path $Workspace 'owned'
$separate = Join-Path $Workspace 'separate'
foreach ($path in @($owned,$separate)) { $null = New-Item -ItemType Directory -Path $path }
$unrelated = Join-Path $separate 'keep.txt'
'unrelated' | Set-Content -LiteralPath $unrelated -Encoding ASCII
$Attempt = Join-Path $Workspace 'current-run'
$marker = '.auditledger-install-attempt'
$claim = Join-Path $owned $marker

$script = Join-Path $PSScriptRoot '../../installer/windows/rollback.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($script, [ref]$tokens, [ref]$errors)
if ($errors) { throw 'Rollback script did not parse.' }
$functions = $ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @('Assert-SafeDirectory','Assert-OwnedTree')
}, $false)
if ($functions.Count -ne 2) { throw 'Rollback guards not found.' }
. ([scriptblock]::Create(($functions.Extent.Text -join [Environment]::NewLine)))

[IO.File]::WriteAllText($claim, $Attempt)
Assert-OwnedTree $owned
[IO.File]::WriteAllText($claim, (Join-Path $Workspace 'other-run'))
try { Assert-OwnedTree $owned; throw 'Ownership guard accepted another attempt.' }
catch { if ($_.Exception.Message -notmatch '^This attempt does not own ') { throw } }

[IO.File]::WriteAllText($claim, $Attempt)
$link = Join-Path $owned 'junction'
$null = New-Item -ItemType Junction -Path $link -Target $separate
try {
    try { Assert-OwnedTree $owned; throw 'The guard accepted a junction inside the candidate.' }
    catch { if ($_.Exception.Message -notmatch '^Unexpected reparse point:') { throw } }
    if ([IO.File]::ReadAllText($unrelated).Trim() -ne 'unrelated') { throw 'Unrelated fixture changed.' }
} finally {
    $candidate = Get-Item -LiteralPath $link -Force
    if ($candidate.FullName -eq [IO.Path]::GetFullPath($link) -and
        ($candidate.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        [IO.Directory]::Delete($link, $false)
    }
}
Write-Output 'PASS. Rollback accepts its own directory and rejects another attempt and a junction.'
