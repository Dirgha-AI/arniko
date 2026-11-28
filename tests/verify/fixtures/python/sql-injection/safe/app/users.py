import sqlite3


def find_user(name):
    connection = sqlite3.connect('users.db')
    cursor = connection.execute('SELECT * FROM users WHERE name = ?', (name,))  # ARNIKO-SINK
    return cursor.fetchall()
