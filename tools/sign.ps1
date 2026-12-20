# Run from a trusted checkout after reviewing the exact index and CI result.
$ErrorActionPreference = "Stop"
Set-Location "$PSScriptRoot/.."
$head = git rev-parse HEAD
if ($LASTEXITCODE -or (git status --porcelain)) { throw "Clean checkout required" }
$repo = "l3ad3r1/esp32-community-firmware"
$main = gh api "repos/$repo/branches/main" --jq .commit.sha
if ($LASTEXITCODE -or $head -ne $main) { throw "Only the current main commit may be published" }
$result = gh run list -R $repo --workflow validate.yml --event push --commit $head -L 1 --json conclusion --jq '.[0].conclusion'
if ($LASTEXITCODE -or $result -ne "success") { throw "Validation must pass for this exact commit" }
$index = [IO.File]::ReadAllBytes((Resolve-Path index.json))
python tools/validate.py --download
if ($LASTEXITCODE -or (git status --porcelain)) { throw "Local validation failed or files changed" }
$key = [Security.Cryptography.ECDsaCng]::new([Security.Cryptography.CngKey]::Open("ESP32CommunityCatalogV1"))
if ([Convert]::ToBase64String($key.ExportSubjectPublicKeyInfo()) -cne (Get-Content catalog.pub -Raw).Trim()) { throw "Wrong signer" }
$issued = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$payload = [Text.Encoding]::UTF8.GetBytes("$issued" + [char]10 + "$head" + [char]10 + [Convert]::ToBase64String($index))
$sig = $key.SignData($payload,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)
$path = Join-Path ([IO.Path]::GetTempPath()) ("esp-release-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $path | Out-Null
$out = Join-Path $path "catalog.sig"
[IO.File]::WriteAllText($out, [Convert]::ToBase64String($sig) + [char]10 + [Text.Encoding]::UTF8.GetString($payload))
Write-Output $out
