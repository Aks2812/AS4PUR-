"""Print a new encryption key for the Reporting module's stored token.

Put it in .env as AS4PUR_REPORT_KEY=<key>, keep a copy somewhere safe (without it
the stored token cannot be read; a new key means saving the token again), restart.
"""
from cryptography.fernet import Fernet

if __name__ == "__main__":
    print(Fernet.generate_key().decode())
