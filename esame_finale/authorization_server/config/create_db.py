from shared.config import   students_connection, tokens_connection


conn = students_connection()

cursor = conn.cursor()
cursor.execute("""
              DROP TABLE students
""")

cursor.execute("""
              
CREATE TABLE IF NOT EXISTS students(
    matricola TEXT PRIMARY KEY,
    password TEXT NOT NULL,
    dip TEXT NOT NULL,
    voted INTEGER DEFAULT 0,
    jti TEXT
)
""")

students = [
    ("12345", "test123", "CHIMICA", 0, "null"),
    ("67890", "password", "INGEGNERIA", 0, "null"),
    ("11111", "studente", "INFORMATICA", 0, "null"),
    ("77777", "password", "CHIMICA", 0, "null"),

    ("22222", "mario123", "INGEGNERIA", 0, "null"),
    ("33333", "rossi456", "CHIMICA", 0, "null"),
    ("44444", "unisa789", "INFORMATICA", 0, "null"),
    ("55555", "voto2026", "INGEGNERIA", 0, "null"),
    ("66666", "sicurezza", "CHIMICA", 0, "null"),
    ("88888", "algoritmi", "INFORMATICA", 0, "null"),
    ("99999", "protocollo", "INGEGNERIA", 0, "null"),
    ("12121", "chimica01", "CHIMICA", 0, "null"),
    ("13131", "rete2026", "INFORMATICA", 0, "null"),
    ("14141", "database", "INGEGNERIA", 0, "null"),
    ("15151", "flaskapp", "CHIMICA", 0, "null"),
    ("16161", "jwttoken", "INFORMATICA", 0, "null"),
    ("17171", "hashchain", "INGEGNERIA", 0, "null"),
    ("18181", "rsaoaep", "CHIMICA", 0, "null"),
    ("19191", "psssign", "INFORMATICA", 0, "null"),
    ("20202", "security", "INGEGNERIA", 0, "null")
]

cursor.executemany("""
INSERT OR IGNORE INTO students
VALUES (?, ?, ?, ?, ?)
""", students)



conn.commit()
conn.close()

conn = tokens_connection()
cursor = conn.cursor()
cursor.execute("""
              DROP TABLE tokens
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS tokens(
    jti TEXT PRIMARY KEY,
    exp TEXT,
    used INTEGER DEFAULT 0
)
""")

conn.commit()
conn.close()



