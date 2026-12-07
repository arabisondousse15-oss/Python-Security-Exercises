import hashlib
import secrets
import hmac
import json
import os
import getpass

# Constants
ITERATIONS = 600000
PASSWORD_FILE = "password_record.json"
MANIFEST_FILE = "file_manifest.json"
CHUNK_SIZE = 4096


# ------------------------------
# 1. Register a password
# ------------------------------
def register_password():
    password = getpass.getpass("Enter a test password: ")

    if password == "":
        print("Password cannot be empty.")
        return

    # Generate a random salt
    salt = secrets.token_bytes(16)

    # Derive password hash using PBKDF2-HMAC-SHA256
    derived_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS
    )

    # Save only salt, hash, and iteration count
    record = {
        "salt": salt.hex(),
        "hash": derived_hash.hex(),
        "iterations": ITERATIONS
    }

    with open(PASSWORD_FILE, "w") as file:
        json.dump(record, file, indent=4)

    print("Password registered successfully.")


# ------------------------------
# 2. Verify a password
# ------------------------------
def verify_password():
    if not os.path.exists(PASSWORD_FILE):
        print("No password record found. Register first.")
        return

    try:
        with open(PASSWORD_FILE, "r") as file:
            record = json.load(file)

        salt = bytes.fromhex(record["salt"])
        stored_hash = record["hash"]
        iterations = record["iterations"]

        password = getpass.getpass("Enter your test password: ")

        # Derive a new hash
        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations
        ).hex()

        # Secure comparison
        if hmac.compare_digest(new_hash, stored_hash):
            print("Correct password!")
        else:
            print("Incorrect password!")

    except (json.JSONDecodeError, KeyError, ValueError, TypeError):
        print("Invalid or corrupted password record.")


# ------------------------------
# 3. Calculate file hash
# ------------------------------
def calculate_file_hash():
    path = input("Enter the file path: ")

    if not os.path.isfile(path):
        print("File not found.")
        return

    sha256 = hashlib.sha256()

    # Read file in chunks
    with open(path, "rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)

            if not chunk:
                break

            sha256.update(chunk)

    digest = sha256.hexdigest()

    # Save reference digest and filename
    manifest = {
        "filename": os.path.basename(path),
        "path": os.path.abspath(path),
        "sha256": digest
    }

    with open(MANIFEST_FILE, "w") as file:
        json.dump(manifest, file, indent=4)

    print("File hash calculated and saved.")
    print("SHA-256:", digest)


# ------------------------------
# 4. Verify file integrity
# ------------------------------
def verify_file_integrity():
    if not os.path.exists(MANIFEST_FILE):
        print("No file manifest found. Calculate the file hash first.")
        return

    try:
        with open(MANIFEST_FILE, "r") as file:
            manifest = json.load(file)

        path = manifest["path"]
        reference_digest = manifest["sha256"]

        if not os.path.isfile(path):
            print("File not found.")
            return

        sha256 = hashlib.sha256()

        # Read file in chunks
        with open(path, "rb") as file:
            while True:
                chunk = file.read(CHUNK_SIZE)

                if not chunk:
                    break

                sha256.update(chunk)

        current_digest = sha256.hexdigest()

        if hmac.compare_digest(current_digest, reference_digest):
            print("File is unchanged. Integrity verified.")
        else:
            print("File has been modified!")

    except (json.JSONDecodeError, KeyError, TypeError):
        print("Invalid or corrupted file manifest.")


# ------------------------------
# 5. Demonstrate avalanche effect
# ------------------------------
def demonstrate_avalanche():
    message1 = input("Enter the first test message: ")

    if message1 == "":
        print("Please enter a non-empty message.")
        return

    # Change exactly one character
    if message1[-1] != "A":
        message2 = message1[:-1] + "A"
    else:
        message2 = message1[:-1] + "B"

    hash1 = hashlib.sha256(message1.encode("utf-8")).digest()
    hash2 = hashlib.sha256(message2.encode("utf-8")).digest()

    print("\nMessage 1:", message1)
    print("Message 2:", message2)

    print("\nHash 1:", hash1.hex())
    print("Hash 2:", hash2.hex())

    # Count different bits
    difference = int.from_bytes(hash1, "big") ^ int.from_bytes(hash2, "big")

    different_bits = difference.bit_count()

    print("\nDifferent bits:", different_bits, "out of 256")


# ------------------------------
# Main menu
# ------------------------------
def main():
    while True:
        print("\n==========================================")
        print(" Secure Password and File Integrity Manager")
        print("==========================================")
        print("1. Register a password")
        print("2. Verify a password")
        print("3. Calculate file hash")
        print("4. Verify file integrity")
        print("5. Demonstrate the avalanche effect")
        print("0. Exit")
        print("==========================================")

        choice = input("Enter your choice: ")

        if choice == "1":
            register_password()

        elif choice == "2":
            verify_password()

        elif choice == "3":
            calculate_file_hash()

        elif choice == "4":
            verify_file_integrity()

        elif choice == "5":
            demonstrate_avalanche()

        elif choice == "0":
            print("Exiting the application.")
            break

        else:
            print("Invalid choice. Please try again.")


# ------------------------------
# Program entry point
# ------------------------------
if __name__ == "__main__":
    main()

