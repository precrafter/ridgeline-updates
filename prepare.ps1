param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][version]$Version,
    [Parameter(Mandatory)][string]$Destination
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$catalog='ridgeline-48.index'
$header='Ridgeline/1 8C7728414C31641C0CE9411DC0E00F2F06915890D7FBF94E63B6592379EE491C A75C696AB83ADD317574B7A781A7AC8DB8A6AA8AB315E6347104E90CF4CACE5A'
if (Test-Path -LiteralPath $Destination) {throw 'Use a new output directory.'}
$zip=[IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Archive).Path)
$rsa=[Security.Cryptography.RSA]::Create()
try {
    $rsa.ImportFromPem([IO.File]::ReadAllText("$PSScriptRoot/channel.pem"))
    $entry=$zip.GetEntry($catalog)
    if (!$entry -or $entry.Length -ge 1048576 -or $entry.Length -le 513) {throw 'Missing or invalid release index.'}
    $bytes=[byte[]]::new($entry.Length)
    $inputStream=$entry.Open()
    try {$inputStream.ReadExactly($bytes,0,$bytes.Length)} finally {$inputStream.Dispose()}
    if ($bytes[512] -ne 10) {throw 'Invalid signature length.'}
    $signature=[Convert]::FromBase64String([Text.Encoding]::ASCII.GetString($bytes,0,512))
    if (!$rsa.VerifyData($bytes,513,$bytes.Length-513,$signature,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
        throw 'Signature verification failed.'
    }
    $lines=[Text.Encoding]::ASCII.GetString($bytes,513,$bytes.Length-513).Split([char]10)
    if ($lines[0] -cne $header -or $lines.Length -ne $zip.Entries.Count) {throw 'Unexpected channel or archive contents.'}
    $dest=(New-Item -ItemType Directory -Path $Destination).FullName
    $previous=[version]'0.22'
    [long]$total=$bytes.Length
    foreach ($line in $lines[1..($lines.Length-1)]) {
        if ($line -cnotmatch '^([0-9]+(?:\.[0-9]+){1,3}) [0-9A-F]{64} [0-9]+ ([0-9A-F]{64}) ([0-9]+)$') {throw 'Invalid signed release entry.'}
        $current=[version]$Matches[1]
        $hash=$Matches[2]
        $size=[long]$Matches[3]
        $total+=$size
        if ($current -le $previous -or $size -lt 1 -or $total -gt 990000000) {throw 'Invalid version order or feed exceeds site capacity.'}
        $previous=$current
        $file="$hash.patch"
        $patch=$zip.GetEntry($file)
        if (!$patch -or $patch.Length -ne $size) {throw "Missing or truncated $file"}
        $path=Join-Path $dest $file
        [IO.Compression.ZipFileExtensions]::ExtractToFile($patch,$path,$false)
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $hash) {throw "Corrupt patch $file"}
    }
    if ($previous -ne $Version -or $Version -lt [version]'0.38.3') {throw 'Unexpected final version.'}
    [IO.File]::WriteAllBytes((Join-Path $dest $catalog),$bytes)
    Write-Output "Verified v$Version with $($lines.Length-1) patches and $total bytes."
} finally {
    $zip.Dispose()
    $rsa.Dispose()
}
