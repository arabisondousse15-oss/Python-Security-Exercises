# Python Security Exercises

A collection of Python projects developed as part of the **Security and Privacy** module.

This repository contains two practical exercises demonstrating cryptographic techniques and secure programming principles.

## Exercise 05: Secure Password and File Integrity Manager

A menu-driven Python application that demonstrates secure password storage and file integrity verification.

**Main Features:**
- Password registration using PBKDF2-HMAC-SHA256.
- Secure password verification using `hmac.compare_digest()`.
- SHA-256 file hashing.
- File integrity verification.
- Demonstration of the Avalanche Effect.

**Technologies:** Python standard library (`hashlib`, `secrets`, `hmac`, `json`, `os`, `getpass`).

[View Exercise 05](./Exercise_05/)

## Exercise 06: Secure Medical Document Exchange

A Python application demonstrating confidential document exchange using hybrid encryption and digital signatures.

**Main Features:**
- RSA key pair generation.
- Digital signatures using RSA-PSS.
- Document encryption using AES-256-GCM.
- AES key encryption using RSA-OAEP.
- Secure document decryption and signature verification.
- Tampering detection.

**Technology:** Python and the `cryptography` library.

[View Exercise 06](./Exercise_06/)

## Project Structure

```text
Python-Security-Exercises/
│
├── Exercise_05/
│   ├── README.md
│   ├── exo5.py
│   └── test_document.txt
│
├── Exercise_06/
│   ├── README.md
│   ├── main.py
│   └── medical_report.txt
│
├── .gitignore
└── README.md
```

## Educational Purpose

These projects were developed for educational purposes to understand cryptographic concepts, password protection, data integrity, confidentiality, and authentication.

**Important:** Only fictional test data should be used. These implementations are educational prototypes and are not intended for production use in real hospital systems.
