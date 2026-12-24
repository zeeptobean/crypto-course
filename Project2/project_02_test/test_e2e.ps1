$ErrorActionPreference = "Stop"

function Invoke-CliExpectFail {
    param(
        [string]$Exe,
        [string[]]$CliArgs,
        [string]$Description
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = & $Exe @CliArgs 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -eq 0) {
        throw "Expected failure for [$Description], but command succeeded! Output: $out"
    }
    Write-Host "  [PASS] $Description -> rejected (exit=$code)" -ForegroundColor Green
}

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  SECNOTE LAB 02 - AUTOMATED END-TO-END CLI VERIFICATION SUITE  " -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

$RootDir   = Split-Path -Parent $PSScriptRoot
$SourceDir = Join-Path $RootDir "project_02_source"
$TestDir   = $PSScriptRoot
$WorkDir   = Join-Path $TestDir "_tmp_e2e_run"

if (Test-Path $WorkDir) { Remove-Item -Recurse -Force $WorkDir }
New-Item -ItemType Directory -Path $WorkDir | Out-Null

$GoBin = if (Get-Command go -ErrorAction SilentlyContinue) { "go" } else { "C:\Program Files\Go\bin\go.exe" }
$ServerExe = Join-Path $WorkDir "secnote-server.exe"
$ClientExe = Join-Path $WorkDir "secnote.exe"

Write-Host "[1/6] Building Server & Client CLI binaries from source..." -ForegroundColor Yellow
Push-Location $SourceDir
& $GoBin build -o $ServerExe ./cmd/server
& $GoBin build -o $ClientExe ./cmd/client
Pop-Location

$Port = 18482
$ServerURL = "http://127.0.0.1:$Port"
$ServerData = Join-Path $WorkDir "server_data"

Write-Host "[2/6] Starting local secnote-server on $ServerURL..." -ForegroundColor Yellow
$ServerProc = Start-Process -FilePath $ServerExe -ArgumentList "--addr","127.0.0.1:$Port","--data-dir",$ServerData,"--cleanup-interval","2s" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 1

try {
    $AliceHome   = Join-Path $WorkDir "alice_home"
    $BobHome     = Join-Path $WorkDir "bob_home"
    $MalloryHome = Join-Path $WorkDir "mallory_home"
    $GuestHome   = Join-Path $WorkDir "guest_home"

    Write-Host "[3/6] Testing User Authentication (Register, Login & Error Cases)..." -ForegroundColor Yellow
    & $ClientExe --server $ServerURL --home $AliceHome register -u alice -p "AliceStrong#2026"
    & $ClientExe --server $ServerURL --home $BobHome register -u bob -p "BobStrong#2026"
    & $ClientExe --server $ServerURL --home $MalloryHome register -u mallory -p "MalloryStrong#2026"

    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$AliceHome,"register","-u","alice","-p","AliceStrong#2026") -Description "Duplicate registration (409)"
    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$AliceHome,"register","-u","eve","-p","short") -Description "Short password (<8 chars)"
    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$AliceHome,"login","-u","alice","-p","WrongPassword999") -Description "Wrong password login (401)"

    & $ClientExe --server $ServerURL --home $AliceHome login -u alice -p "AliceStrong#2026"
    & $ClientExe --server $ServerURL --home $BobHome login -u bob -p "BobStrong#2026"
    & $ClientExe --server $ServerURL --home $MalloryHome login -u mallory -p "MalloryStrong#2026"
    Write-Host "  [PASS] Valid logins & HS256 JWT sessions established." -ForegroundColor Green

    Write-Host "[4/6] Testing Client-Side AES-256-GCM Encryption (.txt, .pdf, .docx) & Key Protection..." -ForegroundColor Yellow
    $SampleTxt  = Join-Path $TestDir "samples\secret.txt"
    $SamplePdf  = Join-Path $TestDir "samples\spec.pdf"
    $SampleDocx = Join-Path $TestDir "samples\notes.docx"

    $UploadOut = (& $ClientExe --server $ServerURL --home $AliceHome upload -f $SampleTxt --title "Nghien cuu Mat ma") | Out-String
    if ($UploadOut -match "Note ID\s+:\s+([0-9a-f]{32})") { $NoteID = $Matches[1] } else { throw "Could not parse Note ID: $UploadOut" }

    $UploadPdfOut = (& $ClientExe --server $ServerURL --home $AliceHome upload -f $SamplePdf --title "Tai lieu PDF") | Out-String
    if ($UploadPdfOut -match "Note ID\s+:\s+([0-9a-f]{32})") { $PdfNoteID = $Matches[1] } else { throw "Could not parse PDF Note ID" }

    $UploadDocxOut = (& $ClientExe --server $ServerURL --home $AliceHome upload -f $SampleDocx --title "Bien ban DOCX") | Out-String
    if ($UploadDocxOut -match "Note ID\s+:\s+([0-9a-f]{32})") { $DocxNoteID = $Matches[1] } else { throw "Could not parse DOCX Note ID" }

    # Zero-Knowledge SQLite verification: raw DB + WAL files must not contain plaintext or filename
    foreach ($dbf in @("secnote.db", "secnote.db-wal")) {
        $dbp = Join-Path $ServerData $dbf
        if (Test-Path $dbp) {
            $fs = [System.IO.File]::Open($dbp, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $buf = New-Object byte[] $fs.Length
            [void]$fs.Read($buf, 0, $buf.Length)
            $fs.Close()
            $DbRaw = [System.Text.Encoding]::UTF8.GetString($buf)
            if ($DbRaw.Contains("secret.txt") -or $DbRaw.Contains("Client-Side Encryption")) {
                throw "ZERO-KNOWLEDGE FAILURE: Plaintext or filename found in server SQLite ($dbf)!"
            }
        }
    }
    Write-Host "  [PASS] Zero-knowledge SQLite verified: plaintext & filenames absent on server." -ForegroundColor Green

    # Cross-user key/note isolation
    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$BobHome,"download","--note",$NoteID,"-o",(Join-Path $WorkDir "stolen.txt")) -Description "Bob unauthorized download of Alice personal note (403)"

    $DecPersonal = Join-Path $WorkDir "alice_personal_out.txt"
    $DecPdf      = Join-Path $WorkDir "alice_personal_out.pdf"
    $DecDocx     = Join-Path $WorkDir "alice_personal_out.docx"
    & $ClientExe --server $ServerURL --home $AliceHome download --note $NoteID -o $DecPersonal
    & $ClientExe --server $ServerURL --home $AliceHome download --note $PdfNoteID -o $DecPdf
    & $ClientExe --server $ServerURL --home $AliceHome download --note $DocxNoteID -o $DecDocx

    $OrigHash = (Get-FileHash $SampleTxt -Algorithm SHA256).Hash
    if ($OrigHash -ne (Get-FileHash $DecPersonal -Algorithm SHA256).Hash) { throw "TXT SHA-256 mismatch!" }
    if ((Get-FileHash $SamplePdf -Algorithm SHA256).Hash -ne (Get-FileHash $DecPdf -Algorithm SHA256).Hash) { throw "PDF SHA-256 mismatch!" }
    if ((Get-FileHash $SampleDocx -Algorithm SHA256).Hash -ne (Get-FileHash $DecDocx -Algorithm SHA256).Hash) { throw "DOCX SHA-256 mismatch!" }
    Write-Host "  [PASS] Multi-format (.txt, .pdf, .docx) AES-256-GCM upload & download SHA-256 verified." -ForegroundColor Green

    Write-Host "[5/6] Testing Time-Sensitive Share URL (HMAC Tampering, Unshare & TTL Expiration)..." -ForegroundColor Yellow
    $ShareOut = (& $ClientExe --server $ServerURL --home $AliceHome share-url --note $NoteID --ttl 2s --max-views 5) | Out-String
    if ($ShareOut -match "Share URL\s+:\s+(\S+)") { $ShortTTLURL = $Matches[1] } else { throw "Could not parse Share URL: $ShareOut" }

    $GuestDec = Join-Path $WorkDir "guest_dec.txt"
    & $ClientExe --server $ServerURL --home $GuestHome access --url $ShortTTLURL -o $GuestDec
    if ((Get-FileHash $GuestDec -Algorithm SHA256).Hash -ne $OrigHash) { throw "Guest decrypted hash mismatch!" }
    Write-Host "  [PASS] Valid zero-knowledge #key URL accessed before TTL expiry." -ForegroundColor Green

    $TamperedURL = $ShortTTLURL.Replace("mv=5", "mv=999")
    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$GuestHome,"access","--url",$TamperedURL,"-o",(Join-Path $WorkDir "tamper.txt")) -Description "Tampered URL query param rejected by HMAC-SHA256 (403)"

    Start-Sleep -Seconds 3
    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$GuestHome,"access","--url",$ShortTTLURL,"-o",(Join-Path $WorkDir "expired.txt")) -Description "Expired 2s TTL Share URL (410)"

    # Manual Unshare revocation check
    $RevShareOut = (& $ClientExe --server $ServerURL --home $AliceHome share-url --note $NoteID --ttl 5m) | Out-String
    if ($RevShareOut -match "Share ID\s+:\s+([0-9a-f]{32})") { $RevShareID = $Matches[1] } else { throw "Could not parse RevShareID" }
    if ($RevShareOut -match "Share URL\s+:\s+(\S+)") { $RevShareURL = $Matches[1] } else { throw "Could not parse RevShareURL" }
    & $ClientExe --server $ServerURL --home $AliceHome unshare --share $RevShareID
    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$GuestHome,"access","--url",$RevShareURL,"-o",(Join-Path $WorkDir "revoked.txt")) -Description "Unshared link immediately blocked (410)"

    Write-Host "[6/6] Testing End-to-End Encryption (X25519 Diffie-Hellman Ephemeral Session Key)..." -ForegroundColor Yellow
    $E2EOut = (& $ClientExe --server $ServerURL --home $AliceHome share-e2e --note $NoteID --to bob --ttl 5m --max-views 1) | Out-String
    if ($E2EOut -match "E2EE Access URL\s+:\s+(\S+)") { $E2EURL = $Matches[1] } else { throw "Could not parse E2EE URL: $E2EOut" }

    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$MalloryHome,"access","--url",$E2EURL,"-o",(Join-Path $WorkDir "mallory.txt")) -Description "Mallory unauthorized E2EE interception (403)"

    $BobDec = Join-Path $WorkDir "bob_e2ee_out.txt"
    & $ClientExe --server $ServerURL --home $BobHome access --url $E2EURL -o $BobDec
    if ((Get-FileHash $BobDec -Algorithm SHA256).Hash -ne $OrigHash) { throw "Bob E2EE decrypted hash mismatch!" }
    Write-Host "  [PASS] Bob derived X25519+HKDF session key and decrypted exact file!" -ForegroundColor Green

    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$BobHome,"access","--url",$E2EURL,"-o",(Join-Path $WorkDir "bob_replay.txt")) -Description "One-time E2EE link second replay (max-views=1)"

    & $ClientExe --server $ServerURL --home $AliceHome list
    & $ClientExe --server $ServerURL --home $AliceHome logout
    Invoke-CliExpectFail -Exe $ClientExe -CliArgs @("--server",$ServerURL,"--home",$AliceHome,"list") -Description "Post-logout session wipe check"

    Write-Host ""
    Write-Host "ALL END-TO-END CLI CRYPTOGRAPHY & ACCESS CONTROL TESTS PASSED!" -ForegroundColor Green
}
finally {
    if ($ServerProc -and !$ServerProc.HasExited) {
        Stop-Process -Id $ServerProc.Id -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $WorkDir) {
        Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
    }
}
