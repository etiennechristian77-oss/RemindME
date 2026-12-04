"""Prints why phone/SMS reminders are not going out. Safe to run any time.
   python check_phone.py          -> report
   python check_phone.py call     -> also place a test call to the first user with a phone
"""
import sys
import psycopg2
from psycopg2.extras import RealDictCursor
import phone

print("SID set:        ", bool(phone.TWILIO_SID))
print("Auth token set: ", bool(phone.TWILIO_TOKEN))
print("From number:    ", phone.TWILIO_FROM or "(missing)")
print("Twilio ready:   ", phone.twilio_ready())

phone.ensure_schema()
print("time column has timezone:", phone._time_has_tz)

conn = psycopg2.connect(phone.DATABASE_URL)
cur = conn.cursor(cursor_factory=RealDictCursor)
cur.execute("SELECT now() AS n")
print("database now():", cur.fetchone()["n"])

cur.execute("SELECT user_id, name, phone FROM users ORDER BY user_id")
users = cur.fetchall()
for u in users:
    p = u["phone"] or ""
    print("user", u["user_id"], u["name"], "phone saved:", ("..." + p[-4:]) if p else "NO")

cur.execute("""SELECT reminder_id, title, reminder_type, status, reminder_time,
                      delivered_at, delivery_status
               FROM reminders WHERE reminder_type IN ('sms','phone_call')
               ORDER BY reminder_id DESC LIMIT 6""")
rows = cur.fetchall()
print("latest sms/phone reminders:", "none" if not rows else "")
for r in rows:
    print(" ", dict(r))

if len(sys.argv) > 1 and sys.argv[1] == "call":
    target = next((u for u in users if u["phone"]), None)
    if not target:
        print("No user has a phone saved.")
    else:
        print("Placing test call ...")
        print(phone.send_call(target["phone"], target["name"], "This is a direct test", ""))
conn.close()
