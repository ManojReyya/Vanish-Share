# VanishShare

A secure, minimal file sharing web app with self-destructing links, optional passwords, decoy files, and QR code sharing. All files are encrypted with AES-256 on the server before storage and decrypted only at download.

## Features

- **AES-256 Encryption**: Every file is encrypted server-side with a unique key and IV before being saved. Files are decrypted only at download.
- **Self-destructing links**: Files are deleted after download or expiration.
- **Password protection**: Optional password (hashed) required to unlock download.
- **Max wrong attempts**: Optional lockout (1–10 tries). Exceeding deletes the file.
- **Decoy file**: Optionally serve a decoy file on wrong password attempts.
- **Time-based expiration**: Set expiry from 1–24 hours.
- **One-time download**: Link is invalidated after first download.
- **QR code sharing**: Share links via QR code.
- **Modern UI**: Responsive, dark/light mode, drag-and-drop, animated.

## Tech Stack

- **Backend**: Python, Flask, SQLite, PyCryptodome (AES)
- **Frontend**: Tailwind CSS, Feather icons, AOS, Vanta.js

## Project Structure

```
vanishshare/
├─ app.py                # Flask app: routes, DB, encryption, file handling
├─ app.db                # SQLite database (auto-created)
├─ uploads/              # Encrypted files and decoys (auto-created)
├─ templates/
│  ├─ index.html         # Landing/upload/share/QR
│  ├─ view.html          # Unlock/download page
│  └─ filenotfound.html  # Expired/deleted/invalid link page
└─ static/
   ├─ js/main.js         # UI helpers, QR, copy link
   ├─ Images/            # Illustrations
   └─ favicon.svg        # App icon
```

## Setup

1. **Requirements**
   - Python 3.9+
   - pip

2. **Install dependencies**
   ```bash
   pip install Flask pycryptodome
   ```

3. **Environment** (recommended for production)
   - `FLASK_SECRET_KEY`: secret key for sessions

   On Windows PowerShell:
   ```powershell
   $env:FLASK_SECRET_KEY = "a-strong-unique-secret"
   ```

## Run

```bash
python app.py
```

App will start at: http://127.0.0.1:5000

## How It Works

- **Upload**: File is encrypted with AES-256 and stored. Metadata (including encryption key/IV, password hash, expiry, decoy info) is saved in SQLite.
- **View**: Checks expiry. If password-protected, verifies password. On wrong password, may serve decoy or lock out after max attempts.
- **Download**: File is decrypted on-the-fly and streamed. Link is one-time; file and record are deleted after download.

## Security Notes

- Each file uses a unique, random AES-256 key and IV (stored base64-encoded in the DB).
- Set a strong `FLASK_SECRET_KEY` and use HTTPS in production.
- No user accounts; all links are anonymous.
- For true zero-knowledge, client-side encryption is required (not implemented).

## Limitations

- Keys/IVs are stored in the database (for demo; use a secure vault in production).
- Single-node, local storage.
- Max file size: 200 MB (configurable).
- No virus scanning or rate limiting.

## License

Not specified. Add a LICENSE file to define usage terms.