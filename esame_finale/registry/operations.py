
from shared.config import registry_connection, students_connection, tokens_connection, SECRET_KEY


conn = registry_connection()

cursor = conn.cursor()

cursor.execute("""
SELECT * FROM votes;
""")

rows = cursor.fetchall()

print(rows)


conn.close()