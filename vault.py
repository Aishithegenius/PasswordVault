import json
import os
import hashlib
import base64
from cryptography.fernet import Fernet

VAULT_FILE = "vault.json"
KEY_FILE = "key.key"

def generate_key(password):
    return base64.urlsafe_b64encode(hashlib.sha256(password.encode()).digest())

def load_key(master_password):
    return generate_key(master_password)

def encrypt_data(key, data):
    f = Fernet(key)
    return f.encrypt(data.encode()).decode()

def decrypt_data(key, data):
    f = Fernet(key)
    return f.decrypt(data.encode()).decode()

def load_vault():
    if not os.path.exists(VAULT_FILE):
        return {}
    with open(VAULT_FILE, "r") as f:
        return json.load(f)

def save_vault(vault):
    with open(VAULT_FILE, "w") as f:
        json.dump(vault, f)

def setup_master():
    print("FIRST TIME SETUP")
    master = input("Create master password: ")
    with open(KEY_FILE, "w") as f:
        f.write(hashlib.sha256(master.encode()).hexdigest())
    print("Master password created!")
    return master

def verify_master():
    if not os.path.exists(KEY_FILE):
        return setup_master()

    stored = open(KEY_FILE).read()
    master = input("Enter master password: ")

    if hashlib.sha256(master.encode()).hexdigest() != stored:
        print("Wrong password!")
        exit()

    return master

def add_password(vault, key):
    site = input("Site/Label: ")
    password = input("Password: ")

    encrypted = encrypt_data(key, password)
    vault[site] = encrypted
    save_vault(vault)

    print("Saved successfully!")

def view_passwords(vault, key):
    if not vault:
        print("Vault is empty")
        return

    for site, enc_pass in vault.items():
        try:
            print(site, ":", decrypt_data(key, enc_pass))
        except:
            print(site, ": [ERROR]")

def delete_password(vault):
    site = input("Enter site to delete: ")
    if site in vault:
        del vault[site]
        save_vault(vault)
        print("Deleted successfully")
    else:
        print("Not found")

def menu():
    master = verify_master()
    key = load_key(master)

    vault = load_vault()

    while True:
        print("\n--- PASSWORD VAULT ---")
        print("1. Add password")
        print("2. View passwords")
        print("3. Delete password")
        print("4. Exit")

        choice = input("Choose: ")

        if choice == "1":
            add_password(vault, key)
        elif choice == "2":
            view_passwords(vault, key)
        elif choice == "3":
            delete_password(vault)
        elif choice == "4":
            break
        else:
            print("Invalid choice")

if __name__ == "__main__":
    menu()