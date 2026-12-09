"""
Cryptography, Key Management & Secure Auth Utils
Author: Danda Nirupa (RAB-2026-5A2B06A17D)
Dependencies: pip install cryptography bcrypt
"""

import os
import bcrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

class CryptoManager:
    # ==========================================
    # 1. AES-256-GCM Symmetric Encryption
    # ==========================================
    @staticmethod
    def generate_aes_key():
        """Generates a 256-bit (32 byte) AES key."""
        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def aes_encrypt(key, plaintext: bytes) -> tuple:
        """Encrypts data using AES-256-GCM and returns (IV, Ciphertext)."""
        aesgcm = AESGCM(key)
        iv = os.urandom(12)  # 96-bit IV recommended for GCM
        ciphertext = aesgcm.encrypt(iv, plaintext, None)
        return iv, ciphertext

    @staticmethod
    def aes_decrypt(key, iv, ciphertext: bytes) -> bytes:
        """Decrypts AES-256-GCM encrypted data."""
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(iv, ciphertext, None)

    # ==========================================
    # 2. RSA Public/Private Key Generation & Signatures
    # ==========================================
    @staticmethod
    def generate_rsa_keypair():
        """Generates an RSA 2048-bit key pair."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        public_key = private_key.public_key()
        return private_key, public_key

    @staticmethod
    def rsa_sign(private_key, message: bytes) -> bytes:
        """Signs a message using RSA Private Key."""
        signature = private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return signature

    @staticmethod
    def rsa_verify(public_key, message: bytes, signature: bytes) -> bool:
        """Verifies a signature using RSA Public Key."""
        try:
            public_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False

    # ==========================================
    # 3. Secure Password Hashing (bcrypt)
    # ==========================================
    @staticmethod
    def hash_password(password: str) -> bytes:
        """Hashes a password with bcrypt (salting + work factor included automatically)."""
        # Generate salt with default work factor (12)
        salt = bcrypt.gensalt(rounds=12)
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed

    @staticmethod
    def verify_password(password: str, hashed: bytes) -> bool:
        """Verifies a plain text password against a bcrypt hash."""
        return bcrypt.checkpw(password.encode('utf-8'), hashed)

# Example Execution
if __name__ == "__main__":
    print("--- Cryptography Demo ---")
    
    # AES Demo
    print("\n[AES-256-GCM]")
    aes_key = CryptoManager.generate_aes_key()
    message = b"Highly confidential internship data."
    iv, ciphertext = CryptoManager.aes_encrypt(aes_key, message)
    decrypted = CryptoManager.aes_decrypt(aes_key, iv, ciphertext)
    print(f"Original: {message}\nDecrypted: {decrypted}")

    # RSA Demo
    print("\n[RSA-2048 Signatures]")
    priv, pub = CryptoManager.generate_rsa_keypair()
    doc = b"Contract signed by Danda Nirupa"
    sig = CryptoManager.rsa_sign(priv, doc)
    is_valid = CryptoManager.rsa_verify(pub, doc, sig)
    print(f"Signature Valid: {is_valid}")

    # Bcrypt Demo
    print("\n[Bcrypt Password Hashing]")
    password = "SuperSecretPassword123!"
    hashed_pw = CryptoManager.hash_password(password)
    print(f"Hashed: {hashed_pw}")
    print(f"Verify Correct PW: {CryptoManager.verify_password(password, hashed_pw)}")
    print(f"Verify Wrong PW: {CryptoManager.verify_password('wrong!', hashed_pw)}")