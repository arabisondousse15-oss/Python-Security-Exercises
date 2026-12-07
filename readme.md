
# Secure Medical Document Exchange

## Project Description
This project implements a secure medical document
exchange system between Dr. Alice and Dr. Bob.

## Security Mechanisms
- RSA 3072-bit for key generation.
- RSA-PSS with SHA-256 for digital signatures.
- AES-256-GCM for document encryption.
- RSA-OAEP with SHA-256 for AES key encryption.
- Base64 encoding for package storage.
- JSON format for secure package creation.

## Main Features
1. Generate RSA key pairs.
2. Protect private keys with passwords.
3. Sign the medical document.
4. Encrypt the document.
5. Securely exchange the AES key.
6. Decrypt and verify the document.
7. Detect unauthorized modifications.

## Requirements
Python 3
cryptography library

## Installation
pip install cryptography

## Execution
python main.py
