#!/usr/bin/env python3
"""Cross-platform end-to-end CLI verification for SecNote Project 2."""

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent
SOURCE_DIR = ROOT_DIR / "project_02_source"


def run_command(args, cwd=None, *, expect_success=True, quiet=False):
    result = subprocess.run(
        [str(arg) for arg in args],
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    if expect_success and result.returncode != 0:
        raise RuntimeError(
            "Command failed (exit {}): {}\n{}".format(
                result.returncode, " ".join(map(str, args)), result.stdout
            )
        )
    if not expect_success and result.returncode == 0:
        raise RuntimeError(
            "Expected command to fail, but it succeeded: {}\n{}".format(
                " ".join(map(str, args)), result.stdout
            )
        )
    if not quiet and result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    return result.stdout


def cli(client_bin, server_url, home, *args, **kwargs):
    return run_command(
        [client_bin, "--server", server_url, "--home", home, *args], **kwargs
    )


def expect_cli_failure(client_bin, server_url, home, description, *args):
    cli(
        client_bin,
        server_url,
        home,
        *args,
        expect_success=False,
        quiet=True
    )
    print("  [PASS] {} -> rejected".format(description))


def parse_field(output, label, pattern):
    match = re.search(pattern, output, re.MULTILINE)
    if not match:
        raise RuntimeError("Could not parse {} from command output:\n{}".format(label, output))
    return match.group(1)


def verify_same_file(original, decrypted, description):
    if original.read_bytes() != decrypted.read_bytes():
        raise RuntimeError("{} differs from original after decryption".format(description))


def choose_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_server(process, port, log_path):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                "Server exited with code {}. See {}".format(process.returncode, log_path)
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Server did not start within 15 seconds. See {}".format(log_path))


def build_binaries(work_dir):
    go_bin = shutil.which("go")
    suffix = ".exe" if os.name == "nt" else ""
    server_bin = work_dir / ("secnote-server" + suffix)
    client_bin = work_dir / ("secnote" + suffix)

    if go_bin:
        print("[1/6] Running Go unit and httptest integration suite...")
        run_command([go_bin, "test", "-v", "./..."], cwd=SOURCE_DIR)
        print("[2/6] Building server and client from Go source...")
        run_command(
            [go_bin, "build", "-o", server_bin, "./cmd/server"], cwd=SOURCE_DIR
        )
        run_command(
            [go_bin, "build", "-o", client_bin, "./cmd/client"], cwd=SOURCE_DIR
        )
        return server_bin, client_bin

    print("[1-2/6] Go not found; looking for prebuilt binaries...")
    prebuilt_server = SOURCE_DIR / "bin" / ("secnote-server" + suffix)
    prebuilt_client = SOURCE_DIR / "bin" / ("secnote" + suffix)
    if prebuilt_server.is_file() and prebuilt_client.is_file():
        return prebuilt_server, prebuilt_client

    raise RuntimeError(
        "Go is not installed and matching prebuilt binaries were not found. "
        "Install Go or build the server and client first."
    )


def verify_database_does_not_leak(server_data):
    needles = (b"secret.txt", b"Client-Side Encryption", b"AES-256-GCM")
    checked = False
    for name in ("secnote.db", "secnote.db-wal"):
        db_path = server_data / name
        if db_path.is_file():
            checked = True
            contents = db_path.read_bytes()
            if any(needle in contents for needle in needles):
                raise RuntimeError(
                    "Zero-knowledge check failed: plaintext or filename found in {}".format(
                        name
                    )
                )
    if not checked:
        raise RuntimeError("SQLite database was not created in {}".format(server_data))
    print("  [PASS] Plaintext markers and original filename absent from server SQLite.")


def run_suite(work_dir, server_bin, client_bin):
    port = choose_port()
    server_url = "http://127.0.0.1:{}".format(port)
    server_data = work_dir / "server_data"
    server_log_path = work_dir / "server.log"
    server_log = server_log_path.open("w", encoding="utf-8")
    server = subprocess.Popen(
        [
            str(server_bin),
            "--addr",
            "127.0.0.1:{}".format(port),
            "--data-dir",
            str(server_data),
            "--cleanup-interval",
            "2s",
        ],
        stdout=server_log,
        stderr=subprocess.STDOUT,
    )

    try:
        print("[2/6] Starting local SecNote server at {}...".format(server_url))
        wait_for_server(server, port, server_log_path)

        alice_home = work_dir / "alice"
        bob_home = work_dir / "bob"
        mallory_home = work_dir / "mallory"
        guest_home = work_dir / "guest"

        print("[3/6] Verifying user authentication and error cases...")
        cli(client_bin, server_url, alice_home, "register", "-u", "alice", "-p", "AliceStrong#2026")
        cli(client_bin, server_url, bob_home, "register", "-u", "bob", "-p", "BobStrong#2026")
        cli(client_bin, server_url, mallory_home, "register", "-u", "mallory", "-p", "MalloryStrong#2026")

        expect_cli_failure(
            client_bin, server_url, alice_home, "Duplicate registration",
            "register", "-u", "alice", "-p", "AliceStrong#2026"
        )
        expect_cli_failure(
            client_bin, server_url, alice_home, "Short password",
            "register", "-u", "eve", "-p", "short"
        )
        expect_cli_failure(
            client_bin, server_url, alice_home, "Wrong password login",
            "login", "-u", "alice", "-p", "WrongPassword999"
        )

        cli(client_bin, server_url, alice_home, "login", "-u", "alice", "-p", "AliceStrong#2026")
        cli(client_bin, server_url, bob_home, "login", "-u", "bob", "-p", "BobStrong#2026")
        cli(client_bin, server_url, mallory_home, "login", "-u", "mallory", "-p", "MalloryStrong#2026")
        print("  [PASS] Valid logins completed.")

        print("[4/6] Verifying AES-256-GCM encryption, decryption, and storage...")
        sample_txt = SCRIPT_DIR / "samples" / "secret.txt"
        sample_pdf = SCRIPT_DIR / "samples" / "spec.pdf"
        sample_docx = SCRIPT_DIR / "samples" / "notes.docx"
        note_id = parse_field(
            cli(client_bin, server_url, alice_home, "upload", "-f", sample_txt, "--title", "Nghien cuu Mat ma"),
            "Note ID", r"Note ID\s*:\s*([0-9a-f]{32})"
        )
        pdf_id = parse_field(
            cli(client_bin, server_url, alice_home, "upload", "-f", sample_pdf, "--title", "Tai lieu PDF"),
            "PDF Note ID", r"Note ID\s*:\s*([0-9a-f]{32})"
        )
        docx_id = parse_field(
            cli(client_bin, server_url, alice_home, "upload", "-f", sample_docx, "--title", "Bien ban DOCX"),
            "DOCX Note ID", r"Note ID\s*:\s*([0-9a-f]{32})"
        )

        verify_database_does_not_leak(server_data)
        expect_cli_failure(
            client_bin, server_url, bob_home, "Bob cannot download Alice's personal note",
            "download", "--note", note_id, "-o", work_dir / "stolen.txt"
        )

        outputs = (
            (sample_txt, work_dir / "out.txt", note_id),
            (sample_pdf, work_dir / "out.pdf", pdf_id),
            (sample_docx, work_dir / "out.docx", docx_id),
        )
        for original, decrypted, current_note_id in outputs:
            cli(
                client_bin, server_url, alice_home,
                "download", "--note", current_note_id, "-o", decrypted
            )
            verify_same_file(original, decrypted, original.name)
        print("  [PASS] TXT, PDF, and DOCX decrypted byte-for-byte identically.")

        print("[5/6] Verifying time-sensitive share access and revocation...")
        share_url = parse_field(
            cli(
                client_bin, server_url, alice_home,
                "share-url", "--note", note_id, "--ttl", "2s", "--max-views", "5"
            ),
            "Share URL", r"Share URL\s*:\s*(\S+)"
        )
        guest_output = work_dir / "guest_out.txt"
        cli(client_bin, server_url, guest_home, "access", "--url", share_url, "-o", guest_output)
        verify_same_file(sample_txt, guest_output, "Shared file")
        print("  [PASS] Valid zero-knowledge share URL accessed before expiry.")

        tampered_url = share_url.replace("mv=5", "mv=999", 1)
        if tampered_url == share_url:
            raise RuntimeError("Could not locate mv=5 in generated share URL to tamper")
        expect_cli_failure(
            client_bin, server_url, guest_home, "Tampered URL rejected",
            "access", "--url", tampered_url, "-o", work_dir / "tamper.txt"
        )

        time.sleep(3)
        expect_cli_failure(
            client_bin, server_url, guest_home, "Expired 2s share URL rejected",
            "access", "--url", share_url, "-o", work_dir / "expired.txt"
        )

        revoke_output = cli(
            client_bin, server_url, alice_home,
            "share-url", "--note", note_id, "--ttl", "5m"
        )
        share_id = parse_field(
            revoke_output, "Share ID", r"Share ID\s*:\s*([0-9a-f]{32})"
        )
        revoke_url = parse_field(
            revoke_output, "Share URL", r"Share URL\s*:\s*(\S+)"
        )
        cli(client_bin, server_url, alice_home, "unshare", "--share", share_id)
        expect_cli_failure(
            client_bin, server_url, guest_home, "Unshared link rejected",
            "access", "--url", revoke_url, "-o", work_dir / "revoked.txt"
        )

        print("[6/6] Verifying X25519 end-to-end encryption and session-key use...")
        e2e_url = parse_field(
            cli(
                client_bin, server_url, alice_home,
                "share-e2e", "--note", note_id, "--to", "bob",
                "--ttl", "5m", "--max-views", "1"
            ),
            "E2EE access URL", r"E2EE Access URL\s*:\s*(\S+)"
        )
        expect_cli_failure(
            client_bin, server_url, mallory_home, "Unauthorized E2EE recipient rejected",
            "access", "--url", e2e_url, "-o", work_dir / "mallory.txt"
        )
        bob_output = work_dir / "bob_e2ee_out.txt"
        cli(client_bin, server_url, bob_home, "access", "--url", e2e_url, "-o", bob_output)
        verify_same_file(sample_txt, bob_output, "Bob's E2EE file")
        print("  [PASS] Bob decrypted the E2EE file.")
        expect_cli_failure(
            client_bin, server_url, bob_home, "One-time E2EE link replay rejected",
            "access", "--url", e2e_url, "-o", work_dir / "bob_replay.txt"
        )

        cli(client_bin, server_url, alice_home, "list")
        cli(client_bin, server_url, alice_home, "logout")
        expect_cli_failure(
            client_bin, server_url, alice_home, "Post-logout session rejected",
            "list"
        )
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
        server_log.close()


def main():
    print("=" * 64)
    print("  SECNOTE LAB 02 - AUTOMATED END-TO-END CLI VERIFICATION SUITE")
    print("=" * 64)
    try:
        with tempfile.TemporaryDirectory(
            prefix="_tmp_e2e_run_", dir=str(SCRIPT_DIR)
        ) as temp_dir:
            work_dir = Path(temp_dir)
            server_bin, client_bin = build_binaries(work_dir)
            run_suite(work_dir, server_bin, client_bin)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print("[FAIL] {}".format(exc), file=sys.stderr)
        return 1

    print()
    print("ALL END-TO-END CLI CRYPTOGRAPHY & ACCESS CONTROL TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
