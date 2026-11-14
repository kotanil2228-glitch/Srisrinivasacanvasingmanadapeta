"""
SRI SRINIVASA CANVASING - Admin Credential Management Utility
Mandapeta, East Godavari District, Andhra Pradesh

Usage:
  Interactive:
    python change_admin.py

  Direct arguments:
    python change_admin.py <new_username> <new_password>
"""

import os
import sys
import getpass
import re
import datetime

# Ensure project root is in sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import db
import auth


def main():
    print("=" * 65)
    print("  SRI SRINIVASA CANVASING - ADMINISTRATOR CREDENTIAL RESET")
    print("  Mandapeta, East Godavari District, Andhra Pradesh")
    print("=" * 65)

    if len(sys.argv) >= 3:
        new_username = sys.argv[1].strip()
        new_password = sys.argv[2]
    else:
        # Check existing admin
        current_admin = db.query_db("SELECT id, username FROM admins ORDER BY id ASC LIMIT 1", one=True)
        if current_admin:
            print(f"Current Administrator: Username = '{current_admin['username']}' (ID: {current_admin['id']})\n")
        else:
            print("No administrator account found in database. Initializing new account.\n")

        new_username = input("Enter new administrator username: ").strip()
        if not new_username:
            print("❌ Error: Username cannot be empty.")
            sys.exit(1)

        new_password = getpass.getpass("Enter new administrator password: ")
        confirm_password = getpass.getpass("Confirm new administrator password: ")

        if new_password != confirm_password:
            print("❌ Error: Passwords do not match.")
            sys.exit(1)

    # Validation
    if len(new_username) < 3 or len(new_username) > 50:
        print("❌ Error: Username must be between 3 and 50 characters.")
        sys.exit(1)

    if not re.match(r"^[a-zA-Z0-9_.-]+$", new_username):
        print("❌ Error: Username may only contain letters, numbers, underscores, dots, or hyphens.")
        sys.exit(1)

    if len(new_password) < 6:
        print("❌ Error: Password must be at least 6 characters long.")
        sys.exit(1)

    new_hash = auth.hash_password(new_password)
    existing_admin = db.query_db("SELECT id, username FROM admins ORDER BY id ASC LIMIT 1", one=True)

    if existing_admin:
        db.query_db(
            "UPDATE admins SET username = ?, password_hash = ? WHERE id = ?",
            (new_username, new_hash, existing_admin["id"]),
            commit=True,
        )
        print("\n✅ Administrator credentials successfully updated!")
        print(f"  • New Username: {new_username}")
        print("  • Password: [UPDATED & SECURELY HASHED]")
        print("  • Database: database.db")
    else:
        now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        db.query_db(
            "INSERT INTO admins (username, password_hash, created_at) VALUES (?, ?, ?)",
            (new_username, new_hash, now_iso),
            commit=True,
        )
        print("\n✅ New administrator account successfully created!")
        print(f"  • Username: {new_username}")
        print("  • Password: [SECURELY HASHED]")

    print("\nYou can now log in at http://127.0.0.1:5000/admin/login with your new credentials.\n")


if __name__ == "__main__":
    main()
