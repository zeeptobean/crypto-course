package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
	"secnote/internal/client"
	"secnote/internal/crypto"
)

func printUsage() {
	fmt.Fprintf(os.Stderr, `SecNote CLI - Zero-Knowledge Encrypted Note Sharing Client

Usage:
  secnote [--server URL] [--home DIR] <command> [flags]

Commands:
  register    Create a new account & generate X25519 identity key pair
  login       Authenticate and unlock local encryption vault
  logout      Revoke JWT token and wipe local session keys
  whoami      Display active session & X25519 public key fingerprint
  upload      Encrypt a file (.txt, .pdf, .docx, ...) with AES-256-GCM and upload
  list        List personal encrypted notes and active/incoming shares
  download    Download and decrypt a personal note
  delete      Delete a personal note (and cascade-revoke all its shares)
  share-url   Create a time-sensitive URL with zero-knowledge #key fragment
  share-e2e   Share a note E2EE with another user via X25519 Diffie-Hellman
  access      Download & decrypt a shared note from a URL or E2EE link
  unshare     Immediately revoke an active share link
`)
}

func promptPasswordIfEmpty(pw, prompt string) (string, error) {
	if pw != "" {
		return pw, nil
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func main() {
	serverURL := os.Getenv("SECNOTE_SERVER")
	if serverURL == "" {
		serverURL = "http://127.0.0.1:8080"
	}
	homeDir := os.Getenv("SECNOTE_HOME")

	args := os.Args[1:]
	for len(args) >= 2 {
		switch args[0] {
		case "--server", "-s":
			serverURL = args[1]
			args = args[2:]
		case "--home":
			homeDir = args[1]
			args = args[2:]
		default:
			goto dispatch
		}
	}

dispatch:
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		if len(args) == 0 {
			os.Exit(1)
		}
		return
	}

	cli, err := client.New(serverURL, homeDir)
	if err != nil {
		fatal(err)
	}

	cmd := args[0]
	cmdArgs := args[1:]

	switch cmd {
	case "register":
		fs := flag.NewFlagSet("register", flag.ExitOnError)
		u := fs.String("u", "", "Username")
		p := fs.String("p", "", "Password (prompted securely if omitted)")
		_ = fs.Parse(cmdArgs)
		if *u == "" {
			fatal(fmt.Errorf("-u <username> is required"))
		}
		pw, err := promptPasswordIfEmpty(*p, "Enter new password: ")
		if err != nil {
			fatal(err)
		}
		res, err := cli.Register(*u, pw)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("[OK] Registered user %q (ID: %s) at %s\n", res.Username, res.UserID, res.CreatedAt.Format(time.RFC3339))

	case "login":
		fs := flag.NewFlagSet("login", flag.ExitOnError)
		u := fs.String("u", "", "Username")
		p := fs.String("p", "", "Password (prompted securely if omitted)")
		_ = fs.Parse(cmdArgs)
		if *u == "" {
			fatal(fmt.Errorf("-u <username> is required"))
		}
		pw, err := promptPasswordIfEmpty(*p, "Enter password: ")
		if err != nil {
			fatal(err)
		}
		res, err := cli.Login(*u, pw)
		if err != nil {
			fatal(err)
		}
		pubBytes, _ := base64.RawURLEncoding.DecodeString(res.X25519PublicKey)
		fmt.Printf("[OK] Logged in as %q\n", res.Username)
		fmt.Printf("     Session expires : %s\n", res.ExpiresAt.Format(time.RFC3339))
		fmt.Printf("     X25519 key FP   : %s\n", crypto.PublicKeyFingerprint(pubBytes))

	case "logout":
		if err := cli.Logout(); err != nil {
			fatal(err)
		}
		fmt.Println("[OK] Logged out, revoked server JWT, and wiped local session keys.")

	case "whoami":
		st, err := cli.LoadSession()
		if err != nil {
			fatal(err)
		}
		pubBytes, _ := base64.RawURLEncoding.DecodeString(st.X25519PublicKey)
		fmt.Printf("Username        : %s\n", st.Username)
		fmt.Printf("User ID         : %s\n", st.UserID)
		fmt.Printf("Server          : %s\n", st.ServerURL)
		fmt.Printf("Session Expires : %s\n", st.ExpiresAt.Format(time.RFC3339))
		fmt.Printf("X25519 Key FP   : %s\n", crypto.PublicKeyFingerprint(pubBytes))

	case "upload":
		fs := flag.NewFlagSet("upload", flag.ExitOnError)
		file := fs.String("f", "", "Path to file to encrypt and upload")
		title := fs.String("title", "", "Optional note title")
		_ = fs.Parse(cmdArgs)
		if *file == "" {
			fatal(fmt.Errorf("-f <filepath> is required"))
		}
		meta, err := cli.UploadNote(*file, *title)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("[OK] Encrypted client-side (AES-256-GCM) & uploaded!\n")
		fmt.Printf("     Note ID         : %s\n", meta.NoteID)
		fmt.Printf("     Ciphertext Size : %d bytes\n", meta.CiphertextSize)
		fmt.Printf("     Created At      : %s\n", meta.CreatedAt.Format(time.RFC3339))

	case "list":
		notes, outgoing, incoming, err := cli.ListNotes()
		if err != nil {
			fatal(err)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "=== PERSONAL ENCRYPTED NOTES ===")
		if len(notes) == 0 {
			fmt.Fprintln(tw, "(none)")
		} else {
			fmt.Fprintln(tw, "NOTE ID\tFILENAME\tTITLE\tPLAIN SIZE\tCIPHER SIZE\tCREATED (UTC)")
			for _, n := range notes {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%d B\t%d B\t%s\n",
					n.NoteID, n.Filename, n.Title, n.OriginalSize, n.CiphertextSize, n.CreatedAt.Format("2006-01-02 15:04:05"))
			}
		}
		fmt.Fprintln(tw)
		fmt.Fprintln(tw, "=== OUTGOING SHARES CREATED BY YOU ===")
		if len(outgoing) == 0 {
			fmt.Fprintln(tw, "(none)")
		} else {
			fmt.Fprintln(tw, "SHARE ID\tNOTE ID\tMODE\tTO\tVIEWS\tAUTH\tSTATUS\tEXPIRES (UTC)")
			for _, sh := range outgoing {
				maxStr := "inf"
				if sh.MaxViews > 0 {
					maxStr = fmt.Sprintf("%d", sh.MaxViews)
				}
				to := sh.RecipientUsername
				if to == "" {
					to = "(anyone w/ #key)"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%s\t%t\t%s\t%s\n",
					sh.ShareID, sh.NoteID[:12]+"...", strings.ToUpper(sh.Mode), to,
					sh.Views, maxStr, sh.RequireAuth, sh.Status, sh.ExpiresAt.Format("2006-01-02 15:04:05"))
			}
		}
		fmt.Fprintln(tw)
		fmt.Fprintln(tw, "=== INCOMING E2EE SHARES FOR YOU ===")
		if len(incoming) == 0 {
			fmt.Fprintln(tw, "(none)")
		} else {
			fmt.Fprintln(tw, "SHARE ID\tFROM\tVIEWS\tSTATUS\tEXPIRES (UTC)\tACCESS URL")
			st, _ := cli.LoadSession()
			base := cli.ServerURL
			if st != nil {
				base = st.ServerURL
			}
			for _, sh := range incoming {
				maxStr := "inf"
				if sh.MaxViews > 0 {
					maxStr = fmt.Sprintf("%d", sh.MaxViews)
				}
				fmt.Fprintf(tw, "%s\t%s\t%d/%s\t%s\t%s\t%s%s\n",
					sh.ShareID, sh.OwnerUsername, sh.Views, maxStr, sh.Status,
					sh.ExpiresAt.Format("2006-01-02 15:04:05"), base, sh.AccessPath)
			}
		}
		_ = tw.Flush()

	case "download":
		fs := flag.NewFlagSet("download", flag.ExitOnError)
		noteID := fs.String("note", "", "Note ID to download and decrypt")
		out := fs.String("o", "", "Output file path (defaults to original filename)")
		_ = fs.Parse(cmdArgs)
		if *noteID == "" {
			fatal(fmt.Errorf("--note <note_id> is required"))
		}
		meta, savedPath, err := cli.DownloadPersonalNote(*noteID, *out)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("[OK] Decrypted & verified SHA-256 (%s...)\n", meta.SHA256Hex[:16])
		fmt.Printf("     Saved to : %s (%d bytes)\n", savedPath, meta.OriginalSize)

	case "delete":
		fs := flag.NewFlagSet("delete", flag.ExitOnError)
		noteID := fs.String("note", "", "Note ID to delete")
		_ = fs.Parse(cmdArgs)
		if *noteID == "" {
			fatal(fmt.Errorf("--note <note_id> is required"))
		}
		if err := cli.DeleteNote(*noteID); err != nil {
			fatal(err)
		}
		fmt.Printf("[OK] Deleted note %s and revoked all associated share links.\n", *noteID)

	case "share-url":
		fs := flag.NewFlagSet("share-url", flag.ExitOnError)
		noteID := fs.String("note", "", "Note ID to share")
		ttl := fs.Duration("ttl", 15*time.Minute, "Link validity duration (e.g. 30s, 10m, 24h)")
		maxViews := fs.Int("max-views", 0, "Maximum allowed accesses (0 = unlimited until expiry)")
		reqAuth := fs.Bool("require-auth", false, "Require recipient to be logged in")
		_ = fs.Parse(cmdArgs)
		if *noteID == "" {
			fatal(fmt.Errorf("--note <note_id> is required"))
		}
		shareURL, info, err := cli.CreateURLShare(*noteID, *ttl, *maxViews, *reqAuth)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("[OK] Created Time-Sensitive Zero-Knowledge Share URL!\n")
		fmt.Printf("     Share ID    : %s\n", info.ShareID)
		fmt.Printf("     Expires At  : %s\n", info.ExpiresAt.Format(time.RFC3339))
		fmt.Printf("     Max Views   : %d (0=unlimited)\n", info.MaxViews)
		fmt.Printf("     RequireAuth : %t\n", info.RequireAuth)
		fmt.Printf("     Share URL   : %s\n", shareURL)

	case "share-e2e":
		fs := flag.NewFlagSet("share-e2e", flag.ExitOnError)
		noteID := fs.String("note", "", "Note ID to share")
		to := fs.String("to", "", "Recipient username")
		ttl := fs.Duration("ttl", 15*time.Minute, "Link validity duration (e.g. 30s, 10m, 24h)")
		maxViews := fs.Int("max-views", 1, "Maximum allowed accesses (default 1)")
		_ = fs.Parse(cmdArgs)
		if *noteID == "" || *to == "" {
			fatal(fmt.Errorf("--note <note_id> and --to <recipient_username> are required"))
		}
		shareURL, info, fp, err := cli.CreateE2EShare(*noteID, *to, *ttl, *maxViews)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("[OK] Created X25519 Diffie-Hellman E2EE Share (ephemeral session key destroyed)!\n")
		fmt.Printf("     Share ID           : %s\n", info.ShareID)
		fmt.Printf("     Recipient          : %s (X25519 FP: %s)\n", *to, fp)
		fmt.Printf("     Expires At         : %s\n", info.ExpiresAt.Format(time.RFC3339))
		fmt.Printf("     Max Views          : %d\n", info.MaxViews)
		fmt.Printf("     E2EE Access URL    : %s\n", shareURL)

	case "access":
		fs := flag.NewFlagSet("access", flag.ExitOnError)
		u := fs.String("url", "", "Temporary share URL (fragment #key or E2EE URL)")
		out := fs.String("o", "", "Output file path (defaults to original filename)")
		_ = fs.Parse(cmdArgs)
		if *u == "" {
			fatal(fmt.Errorf("--url <share_url> is required"))
		}
		meta, savedPath, err := cli.AccessShareURL(*u, *out)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("[OK] Verified URL policy, decrypted note & wiped session key!\n")
		fmt.Printf("     Original File : %s (Title: %s)\n", meta.Filename, meta.Title)
		fmt.Printf("     SHA-256       : %s\n", meta.SHA256Hex)
		fmt.Printf("     Saved To      : %s (%d bytes)\n", savedPath, meta.OriginalSize)

	case "unshare":
		fs := flag.NewFlagSet("unshare", flag.ExitOnError)
		shareID := fs.String("share", "", "Share ID to revoke")
		_ = fs.Parse(cmdArgs)
		if *shareID == "" {
			fatal(fmt.Errorf("--share <share_id> is required"))
		}
		if err := cli.RevokeShare(*shareID); err != nil {
			fatal(err)
		}
		fmt.Printf("[OK] Share %s has been immediately revoked.\n", *shareID)

	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
	os.Exit(1)
}
