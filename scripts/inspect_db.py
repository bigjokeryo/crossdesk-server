#!/usr/bin/env python3
import sqlite3, sys
db = "/var/lib/crossdesk/db/crossdesk-server.db"
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
cur = con.cursor()
def cols(table):
    return [r[1] for r in cur.execute(f"pragma table_info({table})")]

for table in ("accounts", "account_devices", "device_login_tickets", "login_audit"):
    try:
        print(f"{table} cols:", cols(table))
    except Exception as e:
        print(f"{table}: ERR {e}")
print("accounts:", cur.execute("select * from accounts limit 5").fetchall())
print("account_devices:", cur.execute("select * from account_devices limit 10").fetchall())
print("recv tail:", cur.execute(
    "select * from login_audit order by rowid desc limit 8").fetchall())
