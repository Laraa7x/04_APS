import sqlite3

conn = sqlite3.connect("registry.db")

cursor = conn.cursor()
cursor.execute("""
DROP TABLE votes;
""")
cursor.execute("""
CREATE TABLE IF NOT EXISTS votes(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    jti TEXT,
    dip TEXT,
    candidate TEXT,
    signature TEXT,
    timestamp TEXT,
    vote_hash TEXT,
    previous_hash TEXT,
    current_hash TEXT
);
""")

conn.commit()
conn.close()



