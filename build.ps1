# Run from Developer PowerShell for VS 2022 with UWP, Go, CMake, Ninja and MinGW-w64.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Get-VerifiedFile($Url, $Output, $Hash) {
    if (!(Test-Path $Output) -or (Get-FileHash $Output -Algorithm SHA256).Hash -ne $Hash) {
        curl.exe --fail --location --retry 3 --silent --show-error --output "$Output.download" $Url
        if ($LASTEXITCODE -or (Get-FileHash "$Output.download" -Algorithm SHA256).Hash -ne $Hash) {
            throw "Could not verify $Output"
        }
        Move-Item "$Output.download" $Output -Force
    }
}

New-Item -ItemType Directory -Force build | Out-Null
$sources = Get-Content sources.json -Raw | ConvertFrom-Json
Get-VerifiedFile $sources.model.url model.gguf $sources.model.sha256
Get-VerifiedFile $sources.license.url model-license.txt $sources.license.sha256
Get-VerifiedFile $sources.llama.url build/llama.tar.gz $sources.llama.sha256
tar.exe -xzf build/llama.tar.gz -C build
if ($LASTEXITCODE) { throw 'Extraction failed' }
$src = 'build/llama.cpp-b6500'
Copy-Item "$src/LICENSE" llama-license.txt

$env:CGO_ENABLED = '1'
$env:CC = 'gcc'
$env:CXX = 'g++'
$env:GOARCH = 'amd64'
go test -count=1 ./internal/lan ./internal/client ./internal/deploy ./ask ./cmd/xbox
if ($LASTEXITCODE) { throw 'Xbox LAN, deploy, and CLI tests failed' }
cmake -C cpu.cmake -G Ninja -S $src -B build/cpu -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++
if ($LASTEXITCODE) { throw 'CMake configuration failed' }
cmake --build build/cpu --target llama --parallel 3
if ($LASTEXITCODE) { throw 'llama.cpp build failed' }

$root = $PSScriptRoot.Replace('\','/')
$env:CGO_CFLAGS = "`"-I$root/$src/include`" `"-I$root/$src/ggml/include`""
$env:CGO_LDFLAGS = "`"-L$root/build/cpu/src`" `"-L$root/build/cpu/ggml/src`""
$env:RUBYBOX_TEST_MODEL = Join-Path $PSScriptRoot model.gguf
go test -v -tags llama -count=1 '-ldflags=-extldflags=-static' ./engine
if ($LASTEXITCODE) { throw 'Model self-test failed' }
go build -tags llama -buildmode=c-shared '-ldflags=-s -w -extldflags=-static' -o rubybox.dll ./engine
if ($LASTEXITCODE) { throw 'Go DLL build failed' }
$details = objdump.exe -p rubybox.dll
if ($LASTEXITCODE) { throw 'Cannot inspect DLL' }
$imports = $details | Select-String 'DLL Name:'
$imports
if (!$imports -or ($imports -match 'lib(gcc|winpthread|stdc\+\+|ssp|gomp).*\.dll')) {
    throw 'Check DLL runtime dependencies'
}

$subject = 'CN=XboxRubyBox'
$cert = New-SelfSignedCertificate -Type Custom -Subject $subject -KeyUsage DigitalSignature -HashAlgorithm SHA256 `
    -CertStoreLocation Cert:\CurrentUser\My -FriendlyName 'RubyBox development' `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
msbuild RubyBox.csproj /restore /p:Configuration=Debug /p:Platform=x64 /p:GenerateAppxPackageOnBuild=true `
    /p:AppxBundle=Never /p:UapAppxPackageBuildMode=SideloadOnly /p:AppxPackageSigningEnabled=true `
    "/p:PackageCertificateThumbprint=$($cert.Thumbprint)"
if ($LASTEXITCODE) { throw 'UWP packaging failed' }

Add-Type -AssemblyName System.IO.Compression.FileSystem
$package = Get-ChildItem AppPackages -Recurse -File |
    Where-Object { $_.Directory.Name -like '*_Test' -and $_.Extension -in '.appx', '.msix' } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$package) { throw 'Missing sideload package' }
$archive = [System.IO.Compression.ZipFile]::OpenRead($package.FullName)
try {
    foreach ($name in 'AppxSignature.p7x', 'RubyBox.exe', 'rubybox.dll', 'model-license.txt', 'llama-license.txt') {
        $entry = $archive.GetEntry($name)
        if (!$entry -or !$entry.Length) { throw "Missing $name in package" }
    }
    if ($archive.GetEntry('model.gguf')) {
        throw 'model.gguf must not be bundled in MSIX (models live in LocalFolder)'
    }
} finally { $archive.Dispose() }

# Keep only x64 dependencies so ARM/x86 packages are not shipped in the artifact.
$depsDir = Join-Path $package.Directory.FullName 'Dependencies'
if (Test-Path $depsDir) {
    Get-ChildItem $depsDir -Directory | Where-Object { $_.Name -ne 'x64' } | Remove-Item -Recurse -Force
}

$sizeMiB = [Math]::Round($package.Length / 1MB, 2)
Write-Host "Slim MSIX package: $($package.Name) ($sizeMiB MiB)"
Get-FileHash $package.FullName -Algorithm SHA256
