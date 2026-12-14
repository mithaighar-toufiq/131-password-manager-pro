# #131 Password Manager Pro (Intermediate)

An encrypted password vault in a single offline file. The master password
derives an AES-GCM key via PBKDF2 (150,000 iterations, SHA-256); the whole
vault is stored only as ciphertext in localStorage.

## Features
- Create vault / unlock / lock; wrong master password is rejected by AES-GCM
  authentication (decryption simply fails)
- Add / edit / delete / search entries; show/hide and copy passwords
- Password generator (length + symbols) and strength meter
- Export encrypted backup (view JSON or download file) and import it back
- Master password is never stored; plaintext exists only in memory while unlocked

## Run
Open `index.html` in a modern browser (works from `file://`, fully offline).
Requires WebCrypto (`crypto.subtle`); if unavailable the page says so and
stores nothing.

## Tech
Vanilla HTML/CSS/JS in one file, inline SVG logo, WebCrypto AES-GCM +
PBKDF2, `localStorage` for ciphertext only. No network, no transmission.

## Honest limits
- **Forgotten master password = unrecoverable vault.** There is no reset.
- Security depends on master-password strength and on this device/browser;
  malware or someone with your unlocked browser can read entries.
- Clearing browser site data deletes the vault — keep an encrypted export.
- This is a learning project, not an audited password manager; for real
  credentials prefer a well-reviewed dedicated manager.

Built by MITHAIGHAR TOUFIQ
