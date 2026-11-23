import sqlite3
from sqlalchemy import create_engine

# Hardcoded credentials and SQL echo enabled in production
engine = create_engine("postgresql://postgres:secret@db.internal:5432/prod_db", echo=True)

def get_user_by_username(cursor, username: str):
    # Vulnerable to SQL Injection via f-string
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()

def delete_order(cursor, order_id: str):
    # Vulnerable to SQL Injection via string concatenation
    cursor.execute("DELETE FROM orders WHERE order_id = " + order_id)
