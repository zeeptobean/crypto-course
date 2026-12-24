# SecNote Project 2

SecNote is a Go client/server demo for encrypted note storage and sharing. Notes are encrypted on the client with AES-256-GCM, while URL shares and X25519-based end-to-end encrypted shares have separate expiry and view limits.

## Prerequisites

- Windows 11, Ubuntu/Debian, or WSL
- Go 1.26.0 or later
- Python 3.8 or later to run the automated test suite

## Build

Open a terminal in `Project2/project_02_source`:

```bash
cd project_02_source
go mod download
go build -o bin/secnote-server ./cmd/server
go build -o bin/secnote ./cmd/client
```

On Windows, use the same commands but the output binary are `secnote-server.exe` and `secnote.exe`

## Run the Automated Tests

From the `Project2` directory, run the cross-platform end-to-end suite:

```bash
python project_02_test/test_e2e.py
```

The script runs the Go unit and integration tests, builds the client and server, then runs the CLI end-to-end checks. 

## Run the Transport and Sharing Benchmarks

From the `Project2/project_02_source` directory, run:

```bash
go test -run '^$' -bench 'Benchmark(Transport|Share)_' -benchmem ./internal/crypto
```

`-run '^$'` skips tests, while `-bench` selects the transport and sharing benchmarks. `-benchmem` reports memory allocated per operation (`B/op`) and allocations per operation (`allocs/op`) alongside execution time (`ns/op`). The benchmarks compare Base64 JSON with a raw-binary buffer copy, and full-file re-encryption with wrapping the small data-encryption key (DEK). They are local microbenchmarks, not end-to-end network measurements; results vary by machine and Go version.

## Run the Server

In one terminal, from `Project2/project_02_source`:

```bash
./bin/secnote-server --addr 127.0.0.1:8080 --data-dir ./demo_server --cleanup-interval 5s
```

The server listens on `http://127.0.0.1:8080`. Press `Ctrl+C` to stop it gracefully.

## Run the Demo

Open a second terminal and change to `Project2/project_02_source`.

Passwords must contain at least 8 characters. Examples below use placeholders; replace `<password>` with a real password.

### 1. Register and log in

```bash
./bin/secnote --home ./demo_alice register -u alice -p "<alice-password>"
./bin/secnote --home ./demo_bob register -u bob -p "<bob-password>"
./bin/secnote --home ./demo_mal register -u mallory -p "<mallory-password>"

./bin/secnote --home ./demo_alice login -u alice -p "<alice-password>"
./bin/secnote --home ./demo_bob login -u bob -p "<bob-password>"
./bin/secnote --home ./demo_mal login -u mallory -p "<mallory-password>"

./bin/secnote --home ./demo_alice whoami
```

To test a failed login, run the login command with the wrong password:

```bash
./bin/secnote --home ./demo_alice login -u alice -p "wrong-password"
```

Omitting `-p` also opens a secure password prompt.

### 2. Upload and download an encrypted note

```bash
./bin/secnote --home ./demo_alice upload \
  -f ../project_02_test/samples/secret.txt \
  --title "Secret text"

./bin/secnote --home ./demo_alice upload \
  -f ../project_02_test/samples/spec.pdf \
  --title "Specification"
```

List the uploaded notes and copy the required note ID from the output:

```bash
./bin/secnote --home ./demo_alice list
```

Set `NID` in your shell.

**Linux/WSL:**

```bash
NID="<note-id>"
```

**Windows PowerShell:**

```powershell
$NID = "<note-id>"
```

Download the note as its owner or as another user:

**Linux/WSL:**

```bash
./bin/secnote --home ./demo_alice download --note "$NID" -o ./out_alice.txt
./bin/secnote --home ./demo_bob download --note "$NID" -o ./out_stolen.txt
```

**Windows PowerShell:**

```powershell
./bin/secnote --home ./demo_alice download --note $NID -o ./out_alice.txt
./bin/secnote --home ./demo_bob download --note $NID -o ./out_stolen.txt
```

The second command should fail because the note is not owned by Bob.

### 3. Create a URL share

```bash
./bin/secnote --home ./demo_alice share-url \
  --note "$NID" \
  --ttl 5s \
  --max-views 2
```

Copy the `Share URL` value from the output.

**Linux/WSL:**

```bash
URL1="<share-url>"
./bin/secnote --home ./demo_guest access --url "$URL1" -o ./out_guest.txt
sleep 6
./bin/secnote --home ./demo_guest access --url "$URL1" -o ./out_expired.txt
```

**Windows PowerShell:**

```powershell
$URL1 = "<share-url>"
./bin/secnote --home ./demo_guest access --url $URL1 -o ./out_guest.txt
Start-Sleep -Seconds 6
./bin/secnote --home ./demo_guest access --url $URL1 -o ./out_expired.txt
```

After expiry, the second access should fail.

### 4. Create an end-to-end encrypted share

```bash
./bin/secnote --home ./demo_alice share-e2e \
  --note "$NID" \
  --to bob \
  --ttl 5m \
  --max-views 1
```

Copy the `E2EE Access URL` value from the output.

**Linux/WSL:**

```bash
E2E_URL="<e2ee-share-url>"
./bin/secnote --home ./demo_mal access --url "$E2E_URL" -o ./out_mal.txt
./bin/secnote --home ./demo_bob access --url "$E2E_URL" -o ./out_bob.txt
./bin/secnote --home ./demo_bob access --url "$E2E_URL" -o ./out_bob2.txt
```

**Windows PowerShell:**

```powershell
$E2E_URL = "<e2ee-share-url>"
./bin/secnote --home ./demo_mal access --url $E2E_URL -o ./out_mal.txt
./bin/secnote --home ./demo_bob access --url $E2E_URL -o ./out_bob.txt
./bin/secnote --home ./demo_bob access --url $E2E_URL -o ./out_bob2.txt
```

Mallory and Bob's second access should fail: Mallory is not the recipient, and the share allows one view.

### 5. Revoke and clean up

Create a share, copy its `Share ID`, revoke it, and delete the note:

```bash
./bin/secnote --home ./demo_alice share-url \
  --note "$NID" \
  --ttl 1h
```

Then replace `<share-id>`:

**Linux/WSL:**

```bash
./bin/secnote --home ./demo_alice unshare --share "<share-id>"
./bin/secnote --home ./demo_alice delete --note "$NID"
./bin/secnote --home ./demo_alice logout
./bin/secnote --home ./demo_alice list
```

**Windows PowerShell:**

```powershell
./bin/secnote --home ./demo_alice unshare --share "<share-id>"
./bin/secnote --home ./demo_alice delete --note $NID
./bin/secnote --home ./demo_alice logout
./bin/secnote --home ./demo_alice list
```

### 6. Remove generated demo state:

**Linux/WSL:**

```bash
rm -rf ./demo_* ./out_*.txt
```

**Windows PowerShell:**

```powershell
Remove-Item -Recurse -Force ./demo_*
Remove-Item -Force ./out_*.txt
```
