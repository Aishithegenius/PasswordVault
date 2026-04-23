import os
import json
import base64
import hashlib
import getpass
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class PasswordVault:
    def __init__(self, filename="vault.json"):
        self.filename = filename
        self.salt = None
        self.master_hash = None
        self.data = {}
        self.load()

    # ---------------- AUTH ----------------
    def hash_master(self, password):
        return hashlib.sha256((password + str(self.salt)).encode()).hexdigest()

    def setup_master(self, password):
        self.salt = os.urandom(16)
        self.master_hash = self.hash_master(password)
        self.save()
        print("Vault created!")

    def verify_master(self, password):
        return self.hash_master(password) == self.master_hash

    # ---------------- ENCRYPTION ----------------
    def get_key(self):
        return hashlib.sha256(self.salt).digest()

    def encrypt(self, text):
        key = self.get_key()
        iv = os.urandom(16)

        cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
        encryptor = cipher.encryptor()

        encrypted = encryptor.update(text.encode()) + encryptor.finalize()
        return base64.b64encode(iv + encrypted).decode()

    def decrypt(self, text):
        key = self.get_key()

        raw = base64.b64decode(text)
        iv = raw[:16]
        data = raw[16:]

        cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
        decryptor = cipher.decryptor()

        return decryptor.update(data) + decryptor.finalize()

    # ---------------- VAULT OPERATIONS ----------------
    def add(self, site, username, password):
        self.data[site] = {
            "username": self.encrypt(username),
            "password": self.encrypt(password)
        }
        self.save()
        print("Saved!")

    def view(self):
        if not self.data:
            print("Vault empty")
            return

        for site, creds in self.data.items():
            print("\nSITE:", site)
            print("USERNAME:", self.decrypt(creds["username"]).decode())
            print("PASSWORD:", self.decrypt(creds["password"]).decode())

    def delete(self, site):
        if site in self.data:
            del self.data[site]
            self.save()
            print("Deleted!")
        else:
            print("Not found")

    # ---------------- FILE SAVE/LOAD ----------------
    def save(self):
        with open(self.filename, "w") as f:
            json.dump({
                "salt": base64.b64encode(self.salt).decode() if self.salt else None,
                "master_hash": self.master_hash,
                "data": self.data
            }, f)

    def load(self):
        if not os.path.exists(self.filename):
            return

        with open(self.filename, "r") as f:
            content = json.load(f)

        self.salt = base64.b64decode(content["salt"]) if content["salt"] else None
        self.master_hash = content["master_hash"]
        self.data = content["data"]

    # ---------------- CLI MENU ----------------
    def menu(self):
        while True:
            print("\n===== PASSWORD VAULT =====")
            print("1. Add password")
            print("2. View passwords")
            print("3. Delete password")
            print("4. Exit")

            choice = input("Choose: ")

            if choice == "1":
                site = input("Site: ")
                username = input("Username: ")
                password = getpass.getpass("Password: ")
                self.add(site, username, password)

            elif choice == "2":
                self.view()

            elif choice == "3":
                site = input("Site: ")
                self.delete(site)

            elif choice == "4":
                break


# ---------------- RUN ----------------
if __name__ == "__main__":
    vault = PasswordVault()

    if not vault.master_hash:
        print("FIRST TIME SETUP")
        pw = getpass.getpass("Create master password: ")
        vault.setup_master(pw)
    else:
        pw = getpass.getpass("Enter master password: ")

        if not vault.verify_master(pw):
            print("Wrong password")
            exit()

    vault.menu()