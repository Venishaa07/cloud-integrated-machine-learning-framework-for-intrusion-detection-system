"""
One-time migration: encrypt existing sensitive data in `users.db` and in the
prediction_results/ folder.

Encrypted columns:
  - files.filename
  - files.file_content
  - files.file_link
  - files.details
  - users.email

Encrypted files:
  - prediction_results/*.json  (whole file contents wrapped as a Fernet token)

Safe to run multiple times — already-encrypted values are skipped.
"""
import os
import sqlite3
from crypto_utils import encrypt, is_encrypted

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'users.db')
JSON_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'prediction_results')


def migrate_files_table(conn):
    c = conn.cursor()
    c.execute("SELECT id, filename, file_content, file_link, details FROM files")
    rows = c.fetchall()
    updated = skipped = 0
    for row in rows:
        file_id, filename, file_content, file_link, details = row
        new_filename = encrypt(filename)
        new_content = encrypt(file_content)
        new_link = encrypt(file_link)
        new_details = encrypt(details)
        # If nothing changed (all already encrypted or all None), skip
        if (new_filename == filename and new_content == file_content
                and new_link == file_link and new_details == details):
            skipped += 1
            continue
        c.execute(
            "UPDATE files SET filename=?, file_content=?, file_link=?, details=? WHERE id=?",
            (new_filename, new_content, new_link, new_details, file_id),
        )
        updated += 1
    conn.commit()
    print(f"files table:   encrypted {updated} row(s), skipped {skipped} already-encrypted row(s)")


def migrate_users_table(conn):
    c = conn.cursor()
    # users.email only exists if the schema has that column
    c.execute("PRAGMA table_info(users)")
    cols = [r[1] for r in c.fetchall()]
    if 'email' not in cols:
        print("users table:   no email column, nothing to migrate")
        return
    c.execute("SELECT id, email FROM users WHERE email IS NOT NULL AND email != ''")
    rows = c.fetchall()
    updated = skipped = 0
    for uid, email in rows:
        new_email = encrypt(email)
        if new_email == email:
            skipped += 1
            continue
        c.execute("UPDATE users SET email=? WHERE id=?", (new_email, uid))
        updated += 1
    conn.commit()
    print(f"users table:   encrypted {updated} email(s), skipped {skipped} already-encrypted")


def migrate_json_files():
    if not os.path.isdir(JSON_DIR):
        print(f"json files:    directory not found ({JSON_DIR})")
        return
    updated = skipped = 0
    for name in os.listdir(JSON_DIR):
        if not name.endswith('.json'):
            continue
        path = os.path.join(JSON_DIR, name)
        try:
            with open(path, 'r', encoding='utf-8') as f:
                contents = f.read()
        except Exception as e:
            print(f"  skip {name}: read failed ({e})")
            continue
        if is_encrypted(contents.strip()):
            skipped += 1
            continue
        enc = encrypt(contents)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(enc)
        updated += 1
    print(f"json files:    encrypted {updated} file(s), skipped {skipped} already-encrypted")


def main():
    print("=" * 60)
    print("Encrypting existing data in users.db and prediction_results/")
    print("=" * 60)
    conn = sqlite3.connect(DB_PATH)
    try:
        migrate_files_table(conn)
        migrate_users_table(conn)
    finally:
        conn.close()
    migrate_json_files()
    print("=" * 60)
    print("Migration complete.")
    print("=" * 60)


if __name__ == '__main__':
    main()
