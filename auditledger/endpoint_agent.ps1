param([Parameter(Mandatory=$true)][string]$State)

$ErrorActionPreference = 'Stop'
$system = Get-WmiObject -Class Win32_OperatingSystem
if ([Version]$system.Version -lt [Version]'6.1') {
    throw 'The Windows agent requires Windows 7 or later with PowerShell 5.1.'
}
$config = [IO.File]::ReadAllText((Join-Path $State 'agent.json')) | ConvertFrom-Json
$server = [uri]$config.server
if ($server.Scheme -ne 'https' -or $server.UserInfo -or $server.Query -or $server.Fragment -or $server.AbsolutePath -ne '/') {
    throw 'The agent requires a base HTTPS address.'
}
if ([Version]$system.Version -lt [Version]'10.0') {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}
$ca = Join-Path $State 'ca.cer'
$profileTrust = $null -ne $config.PSObject.Properties['server_ca']
$fallbackPort = $config.fallback_port
if ($null -ne $fallbackPort -and ($fallbackPort -isnot [int] -and $fallbackPort -isnot [long] -or
    $fallbackPort -lt 1 -or $fallbackPort -gt 65535 -or $fallbackPort -eq $server.Port)) {
    throw 'Invalid agent TLS fallback port.'
}
if ($fallbackPort -or $profileTrust -or (Test-Path -LiteralPath $ca)) {
    Add-Type -Path (Join-Path $PSScriptRoot 'WindowsAgentTrust.cs')
    if ($profileTrust) {
        [WindowsAgentTrust]::Configure([Convert]::FromBase64String($config.server_ca))
    } elseif (Test-Path -LiteralPath $ca) {
        [WindowsAgentTrust]::Configure($ca)
    }
}
$base = $server.GetLeftPart([UriPartial]::Authority) + '/api/v1/endpoint-agent'
# An enrolled agent connects to the specified IP directly. A desktop proxy
# cannot present the private CA for the agent listener.
[Net.WebRequest]::DefaultWebProxy = $null
$headers = @{Authorization = 'Bearer ' + $config.id + '.' + $config.credential; 'X-AuditLedger-File-Walk' = '1'}

function Invoke-AgentRequest([string]$Receipt, [byte[]]$Payload) {
    $arguments = @{UseBasicParsing=$true; Method='Post'; Headers=$headers; MaximumRedirection=0}
    if ($Receipt) {
        $arguments.Uri = $base + '/result/' + $Receipt
        $arguments.ContentType = 'application/gzip'
        $arguments.Body = $Payload
        $arguments.TimeoutSec = 45
    } else {
        $arguments.Uri = $base + '/poll'
        $arguments.TimeoutSec = 20
    }
    try {
        return Invoke-RestMethod @arguments
    } catch {
        $failure = $_.Exception
        if (!$fallbackPort -or $failure -isnot [Net.WebException]) { throw }
        if ($failure.Response) {
            if ([int]$failure.Response.StatusCode -notin 502,503,504) { throw }
        } elseif ([string]$failure.Status -notin 'ConnectFailure','Timeout','ReceiveFailure','SendFailure','ConnectionClosed','KeepAliveFailure') {
            # Certificate, trust and policy failures are terminal for this request.
            throw
        }
    }
    $frame = @{protocol='auditledger-agent/1'; authorization=$headers.Authorization;
        operation='poll'; file_walk=$true; size=0}
    if ($Receipt) {
        $frame.operation = 'result'
        $frame.receipt = $Receipt
        $frame.size = $Payload.Length
    }
    $reply = [WindowsAgentTrust]::Exchange($server.DnsSafeHost, $fallbackPort,
        ($frame | ConvertTo-Json -Compress), $Payload) | ConvertFrom-Json
    if ($reply.status -ne 200) { throw ('Agent TLS status ' + $reply.status + '.') }
    $reply.reply
}

while ($true) {
    $delay = 12
    try {
        $job = Invoke-AgentRequest
        if ($job.request -match '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') {
            $options = @{InMemory=$true; DeepLocalInventory=$true}
            if ($job.PSObject.Properties['file_walk']) { $options.FileWalk = $job.file_walk }
            $snapshot = & (Join-Path $PSScriptRoot 'collect_windows_snapshot.ps1') @options
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                try {
                    $receipt = Invoke-AgentRequest $job.request $snapshot
                    if ($receipt.saved -isnot [bool] -or !$receipt.saved) {
                        throw 'The server did not acknowledge the snapshot.'
                    }
                    if ($receipt.continuation -is [bool] -and $receipt.continuation) { $delay = 1 }
                    break
                } catch {
                    $response = $_.Exception.Response
                    if ($attempt -eq 3 -or ($response -and [int]$response.StatusCode -lt 500)) { throw }
                    $retryAfter = 0
                    if ($response) {
                        [void][int]::TryParse([string]$response.Headers['Retry-After'], [ref]$retryAfter)
                    }
                    Start-Sleep -Seconds ([Math]::Max(2, [Math]::Min(30, $retryAfter)))
                }
            }
        }
    } catch {
        # Request details can contain the authentication header. Report only the error type.
        $failure = $_.Exception
        $reason = $failure.GetType().Name
        if ($failure -is [Net.WebException]) {
            $reason += ': ' + $failure.Status
            if ($failure.Response) { $reason += ' ' + [int]$failure.Response.StatusCode }
        }
        Write-Warning ('Agent request failed (' + $reason + ').')
    } finally {
        $snapshot = $null
    }
    Start-Sleep -Seconds $delay
}
