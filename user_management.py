import sqlite3 as sql
import time
import random
import bcrypt
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "database_files" / "database.db"


def init_db() -> None:
    """Ensure the database directory, users table, and unique username index exist."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    

    con = sql.connect(DB_PATH)
    try:
        with con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password TEXT NOT NULL
                )
                """
            )
            
    finally:
        con.close()

#Raised when a username is already registered.
class DuplicateUserError(Exception):
    pass


def _hash_password(password: str) -> str:
    # bcrypt stores a salted, intentionally encrypted hash instead of the password.
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")
    

def insertUser(username: str, password: str) -> None:
    cleaned_username = username.strip()
    # Hash before storage and bind all user-provided values as SQL parameters.
    password_hash = _hash_password(password)
    con = sql.connect(DB_PATH)

    #opens a connection to an SQLite database and returns a Connection object
    try: 
        with con: 
            #creates and returns a Cursor object, which you use to run SQL commands and read back query results
            cur = con.cursor()
            #runs a single SQL statement
            cur.execute(
            "INSERT INTO users (username,password) VALUES (?,?)",
            (cleaned_username, password_hash),
            )
            #saves all pending changes
            con.commit()
    except sql.IntegrityError as exc:
        if (
            getattr(exc, "sqlite_errorname", None) in ("SQLITE_CONSTRAINT_UNIQUE", "SQLITE_CONSTRAINT_PRIMARYKEY")
            and "users.username" in str(exc).lower()
        ) or "users.username" in str(exc).lower():
            raise DuplicateUserError from exc
        raise
    finally:
        #safely close the database connection
        con.close()

init_db()

def retrieveUsers(username, password):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    cur.execute(f"SELECT * FROM users WHERE username = '{username}'")
    if cur.fetchone() == None:
        con.close()
        return False
    else:
        cur.execute(f"SELECT * FROM users WHERE password = '{password}'")
        # Plain text log of visitor count as requested by Unsecure PWA management
        with open("visitor_log.txt", "r") as file:
            number = int(file.read().strip())
            number += 1
        with open("visitor_log.txt", "w") as file:
            file.write(str(number))
        # Simulate response time of heavy app for testing purposes
        time.sleep(random.randint(80, 90) / 1000)
        if cur.fetchone() == None:
            con.close()
            return False
        else:
            con.close()
            return True


def insertFeedback(feedback):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    cur.execute(f"INSERT INTO feedback (feedback) VALUES ('{feedback}')")
    con.commit()
    con.close()


def listFeedback():
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    data = cur.execute("SELECT * FROM feedback").fetchall()
    con.close()
    f = open("templates/partials/success_feedback.html", "w")
    for row in data:
        f.write("<p>\n")
        f.write(f"{row[1]}\n")
        f.write("</p>\n")
    f.close()


