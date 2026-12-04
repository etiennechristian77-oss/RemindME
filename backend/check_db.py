# Read-only: prints the shape of your database (no passwords, no data).
import os

import psycopg2
from dotenv import load_dotenv

load_dotenv()

conn = psycopg2.connect(os.getenv("DATABASE_URL"))
cur = conn.cursor()

print("\n=== COLUMNS ===")
cur.execute(
    """
    SELECT table_name, column_name, data_type, is_nullable
    FROM information_schema.columns
    WHERE table_schema = 'public'
    ORDER BY table_name, ordinal_position
    """
)
for table, column, kind, nullable in cur.fetchall():
    print(f"{table}.{column}  {kind}  nullable={nullable}")

print("\n=== CONSTRAINTS ===")
cur.execute(
    """
    SELECT conrelid::regclass, conname, pg_get_constraintdef(oid)
    FROM pg_constraint
    WHERE connamespace = 'public'::regnamespace
      AND contype IN ('c', 'u', 'f')
    ORDER BY 1, 2
    """
)
for table, name, definition in cur.fetchall():
    print(f"{table}: {definition}")

print("\n=== ENUM TYPES ===")
cur.execute(
    """
    SELECT t.typname, e.enumlabel
    FROM pg_type t
    JOIN pg_enum e ON t.oid = e.enumtypid
    ORDER BY t.typname, e.enumsortorder
    """
)
rows = cur.fetchall()
for name, label in rows:
    print(f"{name}: {label}")
if not rows:
    print("(none)")

conn.close()
