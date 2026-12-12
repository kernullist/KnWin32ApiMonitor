function New-KnMonDaemonFixture
{
    param(
        [string]$RuntimeDir,
        [string]$FixturePath,
        [System.Collections.IDictionary]$Record
    )

    # Each registry entry needs its own manifest, index and matching event identities.
    $destination = Join-Path $RuntimeDir "$($Record.sessionId).knapm"
    if (Test-Path -LiteralPath $destination)
    {
        throw "Daemon fixture already exists: $destination"
    }
    Copy-Item -LiteralPath $FixturePath -Destination $destination -Recurse
    $encoding = [System.Text.UTF8Encoding]::new($false)
    $manifestPath = Join-Path $destination "manifest.json"
    $indexPath = Join-Path $destination "index.json"
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $index = Get-Content -LiteralPath $indexPath -Raw | ConvertFrom-Json
    foreach ($metadata in @($manifest, $manifest.session, $index))
    {
        $metadata.sessionId = $Record.sessionId
        $metadata.operationId = $Record.operationId
    }
    $manifest.target.pid = $Record.targetProcessId
    $manifest.session.targetProcessId = $Record.targetProcessId
    $manifest.session.knapmPath = $destination
    $manifest.session.daemonInstanceId = $Record.daemonInstanceId
    $manifest.owner.daemonInstanceId = $Record.daemonInstanceId

    foreach ($name in "audit.jsonl", "agent-events.jsonl")
    {
        $file = Join-Path $destination $name
        $lines = foreach ($line in Get-Content -LiteralPath $file)
        {
            $eventRow = $line | ConvertFrom-Json
            $eventRow.operationId = $Record.operationId
            if ($name -eq "agent-events.jsonl")
            {
                $eventRow.pid = $Record.targetProcessId
            }
            $eventRow | ConvertTo-Json -Depth 16 -Compress
        }
        [System.IO.File]::WriteAllLines($file, [string[]]@($lines), $encoding)
    }
    $chunk = $index.chunks[0]
    $chunkPath = Join-Path $destination $chunk.file
    $trace = Get-Content -LiteralPath $chunkPath -Raw | ConvertFrom-Json
    $trace.pid = $Record.targetProcessId
    [System.IO.File]::WriteAllText($chunkPath, ($trace | ConvertTo-Json -Depth 16 -Compress) + "`n", $encoding)
    $chunk.byteLength = (Get-Item -LiteralPath $chunkPath).Length
    $chunk.sha256 = (Get-FileHash -LiteralPath $chunkPath -Algorithm SHA256).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText($indexPath, ($index | ConvertTo-Json -Depth 16 -Compress), $encoding)
    [System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 16 -Compress), $encoding)
    return $destination
}
