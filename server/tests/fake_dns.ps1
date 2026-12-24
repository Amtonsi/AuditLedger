$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$null = [Console]::In.ReadToEnd()
[Console]::WriteLine('{"asset":"10.42.0.12","hostname":"lab-first"}')
