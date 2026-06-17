import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRET_KEY="UNISA_VOTING_SYSTEM_SECRET_KEY_2026"

def students_connection():
        students = os.path.join(
    BASE_DIR,
    "..",
    "authorization_server",
        "databases",
        "students.db"
    )
        conn = sqlite3.connect(students)
        return conn

def tokens_connection():
        tokens = os.path.join(
    BASE_DIR,
    "..",
    "authorization_server",
        "databases",
        "tokens.db"
    )
        conn = sqlite3.connect(tokens)
        return conn

def registry_connection():
    registry = os.path.join(
    BASE_DIR,
    "..",
        "registry",
        "registry.db"
    )
    conn = sqlite3.connect(registry)
    return conn


        
