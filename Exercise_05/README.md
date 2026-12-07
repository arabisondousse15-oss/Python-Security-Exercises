# Exercise 05: Secure Password and File Integrity Manager

## Description
A Python application that demonstrates password protection and file integrity verification using cryptographic hash functions.

## Features
1. Register a password using PBKDF2-HMAC-SHA256.
2. Verify passwords securely using hmac.compare_digest().
3. Calculate file SHA-256 hashes.
4. Verify file integrity and detect modifications.
5. Demonstrate the Avalanche Effect.

## Technologies
- Python
- hashlib
- secrets
- hmac
- json
- os
- getpass

## Security Features
- Random salt generation.
- 600,000 PBKDF2 iterations.
- No plaintext password storage.
- SHA-256 file integrity verification.
- Chunk-based file reading.

## Execution
Run the application using:

python exo5.py

## Note
This project is developed for educational purposes.
Use test passwords and test files only.
