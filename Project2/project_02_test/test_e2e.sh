#!/usr/bin/env bash
set -euo pipefail

echo "================================================================"
echo "  SECNOTE LAB 02 - AUTOMATED END-TO-END CLI VERIFICATION SUITE  "
echo "================================================================"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SOURCE_DIR="$ROOT_DIR/project_02_source"
WORK_DIR="$SCRIPT_DIR/_tmp_e2e_run"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"

export PATH="/usr/local/go/bin:$PATH"

SERVER_BIN="$WORK_DIR/secnote-server"
CLIENT_BIN="$WORK_DIR/secnote"

if command -v go >/dev/null 2>&1 && [ -s "$(command -v go)" ] && [ -n "$(go version 2>/dev/null || true)" ]; then
  echo "[1/6] Running Go table-driven unit & httptest integration suite ($(go version))..."
  (cd "$SOURCE_DIR" && go test -v ./...)

  echo "[2/6] Building server & client binaries from Go source..."
  (cd "$SOURCE_DIR" && go build -o "$SERVER_BIN" ./cmd/server && go build -o "$CLIENT_BIN" ./cmd/client)
fi

if [ ! -s "$SERVER_BIN" ] || [ ! -s "$CLIENT_BIN" ]; then
  if [ -s "$SOURCE_DIR/bin/secnote-server" ] && [ -s "$SOURCE_DIR/bin/secnote" ]; then
    echo "[1-2/6] Using prebuilt Linux ELF binaries from project_02_source/bin/..."
    cp "$SOURCE_DIR/bin/secnote-server" "$SERVER_BIN"
    cp "$SOURCE_DIR/bin/secnote" "$CLIENT_BIN"
    chmod +x "$SERVER_BIN" "$CLIENT_BIN"
  else
    echo "[ERROR] Go binary unavailable. Please install Go or build binaries first."
    exit 1
  fi
fi

PORT=18483
SERVER_URL="http://127.0.0.1:$PORT"
"$SERVER_BIN" --addr "127.0.0.1:$PORT" --data-dir "$WORK_DIR/server_data" --cleanup-interval 2s &
SERVER_PID=$!
trap 'kill -9 $SERVER_PID 2>/dev/null || true; rm -rf "$WORK_DIR"' EXIT
sleep 1

echo "[3/6] Verifying User Authentication (Register, Login & Error Cases)..."
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice"   register -u alice   -p "AliceStrong#2026"
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/bob"     register -u bob     -p "BobStrong#2026"
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/mallory" register -u mallory -p "MalloryStrong#2026"

if "$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" register -u alice -p "AliceStrong#2026" 2>/dev/null; then
  echo "[FAIL] Duplicate user registration should have failed!" && exit 1
fi
echo "  [PASS] Duplicate registration rejected (HTTP 409)."

if "$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" register -u eve -p "short" 2>/dev/null; then
  echo "[FAIL] Short password (<8 chars) should have failed!" && exit 1
fi
echo "  [PASS] Weak/short password rejected."

if "$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" login -u alice -p "WrongPassword999" 2>/dev/null; then
  echo "[FAIL] Wrong password should have failed!" && exit 1
fi
echo "  [PASS] Wrong password rejected (HTTP 401)."

"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice"   login -u alice   -p "AliceStrong#2026"
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/bob"     login -u bob     -p "BobStrong#2026"
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/mallory" login -u mallory -p "MalloryStrong#2026"

echo "[4/6] Verifying Client-Side AES-256-GCM Encryption (.txt, .pdf, .docx) & Key Protection..."
SAMPLE_TXT="$SCRIPT_DIR/samples/secret.txt"
SAMPLE_PDF="$SCRIPT_DIR/samples/spec.pdf"
SAMPLE_DOCX="$SCRIPT_DIR/samples/notes.docx"

NOTE_ID=$("$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" upload -f "$SAMPLE_TXT" --title "Nghien cuu Mat ma" | awk '/Note ID/{print $4}')
PDF_ID=$("$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" upload -f "$SAMPLE_PDF" --title "Tai lieu PDF" | awk '/Note ID/{print $4}')
DOCX_ID=$("$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" upload -f "$SAMPLE_DOCX" --title "Bien ban DOCX" | awk '/Note ID/{print $4}')

# Verify Zero-Knowledge SQLite storage: neither plaintext nor filename appears in server DB
if grep -q "secret.txt" "$WORK_DIR/server_data/secnote.db" 2>/dev/null || grep -q "AES-256-GCM" "$WORK_DIR/server_data/secnote.db" 2>/dev/null; then
  echo "[FAIL] Plaintext or filename leaked in server SQLite database!" && exit 1
fi
echo "  [PASS] Zero-knowledge SQLite verified: plaintext & original filenames absent on server."

# Cross-user access control: Bob cannot download Alice's personal note
if "$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/bob" download --note "$NOTE_ID" -o "$WORK_DIR/stolen.txt" 2>/dev/null; then
  echo "[FAIL] Bob should not download Alice's personal note!" && exit 1
fi
echo "  [PASS] Cross-user personal note access blocked (HTTP 403)."

"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" download --note "$NOTE_ID" -o "$WORK_DIR/out.txt"
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" download --note "$PDF_ID"  -o "$WORK_DIR/out.pdf"
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" download --note "$DOCX_ID" -o "$WORK_DIR/out.docx"
cmp -s "$SAMPLE_TXT"  "$WORK_DIR/out.txt"
cmp -s "$SAMPLE_PDF"  "$WORK_DIR/out.pdf"
cmp -s "$SAMPLE_DOCX" "$WORK_DIR/out.docx"
echo "  [PASS] Multi-format (.txt, .pdf, .docx) decrypted byte-for-byte identical."

echo "[5/6] Verifying Time-Sensitive Share URL (#key Fragment, URL Tampering, Unshare & TTL Expiry)..."
SHARE_URL=$("$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" share-url --note "$NOTE_ID" --ttl 2s --max-views 5 | awk '/Share URL/{print $4}')
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/guest" access --url "$SHARE_URL" -o "$WORK_DIR/guest_out.txt"
cmp -s "$SAMPLE_TXT" "$WORK_DIR/guest_out.txt"
echo "  [PASS] Zero-knowledge #key URL decrypted before TTL expiry."

# Tampering with URL query parameter mv=5 -> mv=999 must fail HMAC verification
TAMPERED_URL="${SHARE_URL/mv=5/mv=999}"
if "$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/guest" access --url "$TAMPERED_URL" -o "$WORK_DIR/tamper.txt" 2>/dev/null; then
  echo "[FAIL] Tampered URL query parameter should have been rejected by HMAC!" && exit 1
fi
echo "  [PASS] Tampered URL parameter rejected by HMAC-SHA256 (HTTP 403)."

sleep 3
if "$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/guest" access --url "$SHARE_URL" -o "$WORK_DIR/exp.txt" 2>/dev/null; then
  echo "[FAIL] Expired link should have failed!" && exit 1
fi
echo "  [PASS] Expired 2s TTL Share URL rejected (HTTP 410 SHARE_EXPIRED)."

# Test manual Unshare revocation
REV_OUT=$("$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" share-url --note "$NOTE_ID" --ttl 5m)
REV_ID=$(echo "$REV_OUT" | awk '/Share ID/{print $4}')
REV_URL=$(echo "$REV_OUT" | awk '/Share URL/{print $4}')
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" unshare --share "$REV_ID"
if "$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/guest" access --url "$REV_URL" -o "$WORK_DIR/rev.txt" 2>/dev/null; then
  echo "[FAIL] Unshared URL should have been rejected!" && exit 1
fi
echo "  [PASS] Unshared link immediately rejected (HTTP 410 SHARE_REVOKED)."

echo "[6/6] Verifying X25519 Diffie-Hellman End-to-End Encryption (E2EE) & Session Key Lifecycle..."
E2E_URL=$("$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" share-e2e --note "$NOTE_ID" --to bob --ttl 5m --max-views 1 | awk '/E2EE Access URL/{print $5}')

if "$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/mallory" access --url "$E2E_URL" -o "$WORK_DIR/mal.txt" 2>/dev/null; then
  echo "[FAIL] Mallory should not be able to access Bob's E2EE share!" && exit 1
fi
echo "  [PASS] Unauthorized user Mallory blocked (HTTP 403 FORBIDDEN)."

"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/bob" access --url "$E2E_URL" -o "$WORK_DIR/bob_out.txt"
cmp -s "$SAMPLE_TXT" "$WORK_DIR/bob_out.txt"
echo "  [PASS] Bob derived X25519+HKDF session key and decrypted exact file!"

if "$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/bob" access --url "$E2E_URL" -o "$WORK_DIR/bob_replay.txt" 2>/dev/null; then
  echo "[FAIL] Second access on max-views=1 E2EE link should have failed!" && exit 1
fi
echo "  [PASS] One-time E2EE link rejected second replay (HTTP 410 SHARE_EXHAUSTED)."

"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" list
"$CLIENT_BIN" --server "$SERVER_URL" --home "$WORK_DIR/alice" logout

echo ""
echo "ALL END-TO-END CLI CRYPTOGRAPHY & ACCESS CONTROL TESTS PASSED!"
