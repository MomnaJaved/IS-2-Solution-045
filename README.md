# Web-Based Text Encryption Tool

Single-page web application: enter text, choose a method (or use **Compute SHA-256**), and encrypt, decrypt, or hash via a small **Node.js** backend using the built-in `crypto` module.

## Requirements

- [Node.js](https://nodejs.org/) 18 or newer

## Run locally

```bash
cd "Assignment 2 - IS"
npm start
```

Open the URL printed in the terminal (default **http://localhost:3000**). If port 3000 is already in use, the server tries **3001–3015** automatically unless you set `PORT` (then only that port is used).

## Features

| Area | What is implemented |
|------|------------------------|
| UI | Plain text/ciphertext input, method dropdown, encrypt/decrypt/hash actions, output area |
| Algorithms | Caesar cipher, AES-256-CBC, Triple-DES-CBC, Base64, RSA-OAEP (2048-bit), SHA-256 |
| Validation | Empty input blocked; encrypt/decrypt require a selected method (hash sets SHA-256 automatically) |
| Bonus | Decryption (where applicable), SHA-256 hashing, **Copy** output button |

**Notes for markers**

- **Passphrase:** AES and Triple-DES use an optional passphrase; if left blank, a fixed demo default is used (see `crypto-service.js`). This is for coursework, not production.
- **RSA:** A new key pair is generated each time the server starts. Decrypt only works for ciphertext produced in the same server run. Plaintext is limited to **190 bytes** (UTF-8).
- **Report:** See [REPORT.md](REPORT.md) for a short explanation of the techniques used.

## Submission checklist

- [ ] Push source to GitHub
- [ ] Attach or link **REPORT.md** (or PDF) as the written report
- [ ] Record a short **demo video** showing encrypt, decrypt, hash, validation, and copy

## Project layout

```
├── server.js           # HTTP server + static files + /api/crypto
├── crypto-service.js   # Cipher/hash logic
├── public/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── package.json
└── REPORT.md
```
# IS-2-Solution-045
# IS-2-Solution-045
