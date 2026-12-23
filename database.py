import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "database.db"


def get_db_connection():

    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row

    return conn


def init_db():

    conn = get_db_connection()

    # Users table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            two_factor_secret TEXT,
            two_factor_enabled INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP

        )
    """)

    # Login activity table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS login_activity (

            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            status TEXT NOT NULL,
            activity_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP

        )
    """)

    conn.commit()
    conn.close()

    print("[+] Database initialized successfully!")


def create_user(username, email, password_hash):

    conn = get_db_connection()

    try:

        conn.execute("""
            INSERT INTO users
            (username, email, password_hash)

            VALUES (?, ?, ?)
        """, (username, email, password_hash))

        conn.commit()

        return True

    except sqlite3.IntegrityError:

        return False

    finally:

        conn.close()


def get_user_by_email(email):

    conn = get_db_connection()

    user = conn.execute("""
        SELECT * FROM users
        WHERE email = ?
    """, (email,)).fetchone()

    conn.close()

    return user


def get_user_by_id(user_id):

    conn = get_db_connection()

    user = conn.execute("""
        SELECT * FROM users
        WHERE id = ?
    """, (user_id,)).fetchone()

    conn.close()

    return user


def update_two_factor(user_id, secret, enabled):

    conn = get_db_connection()

    conn.execute("""
        UPDATE users

        SET two_factor_secret = ?,
            two_factor_enabled = ?

        WHERE id = ?
    """, (secret, enabled, user_id))

    conn.commit()
    conn.close()


# Record login activity
def record_login_activity(email, status):

    conn = get_db_connection()

    conn.execute("""
        INSERT INTO login_activity
        (email, status)

        VALUES (?, ?)
    """, (email, status))

    conn.commit()
    conn.close()


# Count registered users
def count_users():

    conn = get_db_connection()

    result = conn.execute("""
        SELECT COUNT(*) AS total
        FROM users
    """).fetchone()

    conn.close()

    return result["total"]


# Get recent login activities
def get_recent_activity():

    conn = get_db_connection()

    activities = conn.execute("""
        SELECT *
        FROM login_activity

        ORDER BY id DESC

        LIMIT 10
    """).fetchall()

    conn.close()

    return activities