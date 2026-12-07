
# Exercise 06: Secure Medical Document Exchange

## Description
A Python application that demonstrates secure medical document exchange using hybrid encryption and digital signatures.

## Features
1. Generate RSA key pairs for Dr. Alice and Dr. Bob.
2. Sign the original medical document using RSA-PSS.
3. Encrypt the document using AES-256-GCM.
4. Encrypt the AES key using RSA-OAEP.
5. Decrypt the document using Dr. Bob's private key.
6. Verify the digital signature using Dr. Alice's public key.
7. Detect unauthorized modifications through tampering tests.

## Technologies
- Python
- cryptography library
- RSA
- AES-GCM
- Digital Signatures
- Base64
- JSON

## Execution
Install the required library:

pip install cryptography

Run the application:

python main.py

## Note
This project is developed for educational purposes.
Only synthetic test documents should be used.
