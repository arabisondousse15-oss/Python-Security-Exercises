# ==========================================
# SECURE MEDICAL DOCUMENT EXCHANGE
# ==========================================

# Import required libraries

import os
import json
import base64
from getpass import getpass

from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    padding
)

from cryptography.hazmat.primitives import hashes, serialization

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography.exceptions import InvalidSignature, InvalidTag


# ==========================================
# CONSTANTS
# ==========================================

DOCUMENT_FILE = "medical_report.txt"
PACKAGE_FILE = "medical_package.json"

ALICE_PRIVATE = "alice_private.pem"
ALICE_PUBLIC = "alice_public.pem"

BOB_PRIVATE = "bob_private.pem"
BOB_PUBLIC = "bob_public.pem"

AAD = b"medical-document-v1"


# ==========================================
# BASE64 FUNCTIONS
# ==========================================

def encode_data(data):
    return base64.b64encode(data).decode("utf-8")


def decode_data(data):
    return base64.b64decode(data)


# ==========================================
# 1. RSA KEY GENERATION
# ==========================================

def generate_key_pair(private_file, public_file, password):

    # Generate RSA private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072
    )

    # Extract public key
    public_key = private_key.public_key()

    # Save encrypted private key
    encrypted_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        )
    )

    with open(private_file, "wb") as file:
        file.write(encrypted_private)

    # Save public key
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(public_file, "wb") as file:
        file.write(public_pem)

    return public_key


# ==========================================
# LOAD PRIVATE KEY
# ==========================================

def load_private_key(filename, password):

    with open(filename, "rb") as file:

        private_key = serialization.load_pem_private_key(
            file.read(),
            password=password.encode("utf-8")
        )

    return private_key


# ==========================================
# LOAD PUBLIC KEY
# ==========================================

def load_public_key(filename):

    with open(filename, "rb") as file:

        public_key = serialization.load_pem_public_key(
            file.read()
        )

    return public_key


# ==========================================
# 2. DOCUMENT PREPARATION
# ==========================================

def load_document():

    # Check if the document exists
    if not os.path.exists(DOCUMENT_FILE):

        with open(DOCUMENT_FILE, "w", encoding="utf-8") as file:

            file.write(
                "CONFIDENTIAL MEDICAL REPORT\n"
                "Patient ID: TEST-001\n"
                "Patient Name: Fictional Patient\n"
                "Blood Pressure: 120/80 mmHg\n"
                "Heart Rate: 75 bpm\n"
                "Medical Observation: Stable condition.\n"
                "Doctor: Dr. Alice\n"
            )

    # Read the document
    with open(DOCUMENT_FILE, "rb") as file:

        document = file.read()

    print("[2] Original medical document loaded.")

    return document


# ==========================================
# 3. DIGITAL SIGNATURE
# ==========================================

def sign_document(document, alice_private_key):

    signature = alice_private_key.sign(

        document,

        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),

        hashes.SHA256()
    )

    print("[3] Digital signature created by Dr. Alice.")

    return signature


# ==========================================
# 4. HYBRID ENCRYPTION
# ==========================================

def encrypt_document(document, bob_public_key):

    # Generate a fresh AES-256 key
    aes_key = AESGCM.generate_key(bit_length=256)

    # Create AES-GCM object
    aes = AESGCM(aes_key)

    # Generate a fresh 96-bit nonce
    nonce = os.urandom(12)

    # Encrypt the document
    ciphertext = aes.encrypt(
        nonce,
        document,
        AAD
    )

    print("[4] Document encrypted with AES-256-GCM.")

    # Encrypt the AES key using Bob's public key
    encrypted_aes_key = bob_public_key.encrypt(

        aes_key,

        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    print("[5] AES key encrypted with Dr. Bob's RSA public key.")

    return ciphertext, nonce, encrypted_aes_key


# ==========================================
# 5. PACKAGE CREATION
# ==========================================

def save_package(ciphertext, nonce, encrypted_aes_key, signature):

    package = {

        "ciphertext": encode_data(ciphertext),

        "nonce": encode_data(nonce),

        "encrypted_aes_key": encode_data(encrypted_aes_key),

        "signature": encode_data(signature),

        "aad": encode_data(AAD)

    }

    with open(PACKAGE_FILE, "w", encoding="utf-8") as file:

        json.dump(package, file, indent=4)

    print("[6] Secure package saved:", PACKAGE_FILE)


# ==========================================
# 6. RECIPIENT SIDE: DR. BOB
# ==========================================

def receive_package(bob_private_key, alice_public_key):

    print("\n--- Recipient side: Dr. Bob ---")

    # Load the package
    with open(PACKAGE_FILE, "r", encoding="utf-8") as file:
        package = json.load(file)

    # Decode Base64 data
    ciphertext = decode_data(package["ciphertext"])
    nonce = decode_data(package["nonce"])
    encrypted_aes_key = decode_data(package["encrypted_aes_key"])
    signature = decode_data(package["signature"])
    aad = decode_data(package["aad"])

    # Recover AES key using Bob's private key
    aes_key = bob_private_key.decrypt(

        encrypted_aes_key,

        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    print("AES key recovered successfully.")

    # Decrypt the document
    aes = AESGCM(aes_key)

    document = aes.decrypt(
        nonce,
        ciphertext,
        aad
    )

    print("Document decrypted successfully.")

    # Verify Alice's digital signature
    try:

        alice_public_key.verify(

            signature,
            document,

            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),

            hashes.SHA256()
        )

        print("Signature verification: VALID")
        print("The document is authentic and has not been modified.")

    except InvalidSignature:

        print("Signature verification: INVALID")
        print("The document's authenticity could not be verified.")

    return document, package


def tampering_test(package, bob_private_key, alice_public_key):
    print("\n--- Tampering Test ---")

    # Test 1: Modify the encrypted data
    print("\n[Test 1] Modifying the encrypted document...")

    modified_ciphertext = decode_data(package["ciphertext"])

    if len(modified_ciphertext) > 0:
        modified_ciphertext = (
            modified_ciphertext[:-1]
            + bytes([modified_ciphertext[-1] ^ 1])
        )

    try:
        aes_key = bob_private_key.decrypt(
            decode_data(package["encrypted_aes_key"]),
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        aes = AESGCM(aes_key)

        aes.decrypt(
            decode_data(package["nonce"]),
            modified_ciphertext,
            decode_data(package["aad"])
        )

        print("Warning: Tampering was not detected.")

    except InvalidTag:
        print("Tampering detected!")
        print("AES-GCM authentication failed.")

    # Test 2: Modify the recovered document
    print("\n[Test 2] Modifying the original document...")

    original_document = load_document()
    modified_document = original_document + b"\nUnauthorized modification"

    try:
        alice_public_key.verify(
            decode_data(package["signature"]),
            modified_document,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print("Warning: Signature verification succeeded.")

    except InvalidSignature:
        print("Tampering detected!")
        print("Digital signature verification failed.")


# ==========================================
# 7. MAIN FUNCTION
# ==========================================

def main():

    print("====================================")
    print(" SECURE MEDICAL DOCUMENT EXCHANGE")
    print("====================================")

    # Step 1: Get passwords
    alice_password = getpass("Enter password for Dr. Alice: ")
    bob_password = getpass("Enter password for Dr. Bob: ")

    # Step 2: Generate RSA key pairs
    generate_key_pair(
        ALICE_PRIVATE,
        ALICE_PUBLIC,
        alice_password
    )

    generate_key_pair(
        BOB_PRIVATE,
        BOB_PUBLIC,
        bob_password
    )

    print("[1] RSA key pairs generated successfully.")

    # Step 3: Load keys
    alice_private_key = load_private_key(
        ALICE_PRIVATE,
        alice_password
    )

    bob_private_key = load_private_key(
        BOB_PRIVATE,
        bob_password
    )

    alice_public_key = load_public_key(ALICE_PUBLIC)
    bob_public_key = load_public_key(BOB_PUBLIC)

    # Step 4: Load medical document
    document = load_document()

    # Step 5: Alice signs the document
    signature = sign_document(
        document,
        alice_private_key
    )

    # Step 6: Encrypt the document
    ciphertext, nonce, encrypted_aes_key = encrypt_document(
        document,
        bob_public_key
    )

    # Step 7: Save secure package
    save_package(
        ciphertext,
        nonce,
        encrypted_aes_key,
        signature
    )

    # Step 8: Bob receives and verifies the package
    recovered_document, package = receive_package(
        bob_private_key,
        alice_public_key
    )

    print("\n--- Recovered Medical Document ---")
    print(recovered_document.decode("utf-8"))

    # Step 9: Test tampering
    tampering_test(
        package,
        bob_private_key,
        alice_public_key
    )

    print("\n====================================")
    print(" PROGRAM EXECUTION COMPLETED")
    print("====================================")


# ==========================================
# PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":
    main()
