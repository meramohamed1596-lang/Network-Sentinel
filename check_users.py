import sqlite3
conn = sqlite3.connect(r'C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-final-20261125\backups\working-copy-20261206\network_system.db')
conn.row_factory = sqlite3.Row
cursor = conn.cursor()
cursor.execute('SELECT id, name, company, email, role, created_at FROM users')
for row in cursor.fetchall():
    print(dict(row))
conn.close()