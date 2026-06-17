import sqlite3

from flask import app

def results():

    conn = sqlite3.connect("registry.db")

    cursor = conn.cursor()

    cursor.execute("""
        SELECT
                   id,
                   previous_hash,
                   current_hash
                   FROM votes;
                   """)

    results = cursor.fetchall()
    print(results)

    conn.close()

    return str(results)

results()