import os
import time

import psycopg2
import psycopg2.extras

from .auth import hash_pw

DATABASE_URL = os.getenv("DATABASE_URL")

SCHEMA = """
DROP TABLE IF EXISTS contracts, customers, employees, users CASCADE;
CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT, role TEXT);
CREATE TABLE employees (id SERIAL PRIMARY KEY, name TEXT, department TEXT, salary INT);
CREATE TABLE customers (id SERIAL PRIMARY KEY, name TEXT, country TEXT, contact_email TEXT);
CREATE TABLE contracts (id SERIAL PRIMARY KEY, customer_id INT, amount INT, status TEXT);
"""

EMPLOYEES = [
    ("Salma Idrissi", "Engineering", 18500), ("Youssef Amrani", "Engineering", 21000),
    ("Nadia Berrada", "HR", 16000), ("Omar Tazi", "Finance", 24000),
    ("Hind Lahlou", "Sales", 15500), ("Karim Alaoui", "Security", 27000),
    ("Imane Chraibi", "Sales", 14800), ("Reda Fassi", "CEO", 65000),
]
CUSTOMERS = [
    ("Atlas Telecom", "MA", "it@atlas-telecom.example"), ("Nordic Pay", "SE", "sec@nordicpay.example"),
    ("Banque Horizon", "FR", "dsi@horizon.example"), ("Medina Retail", "MA", "ops@medina.example"),
]
CONTRACTS = [(1, 120000, "active"), (2, 340000, "active"), (3, 910000, "negotiation"), (4, 56000, "expired")]
USERS = [("alice", "alice123", "user"), ("bob", "bob123", "admin")]


def get_conn():
    last = None
    for _ in range(20):
        try:
            conn = psycopg2.connect(DATABASE_URL)
            conn.autocommit = True
            return conn
        except psycopg2.OperationalError as e:
            last = e
            time.sleep(1)
    raise last


def init_and_seed():
    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute(SCHEMA)
        for u, pw, role in USERS:
            cur.execute("INSERT INTO users VALUES (%s,%s,%s)", (u, hash_pw(pw), role))
        cur.executemany("INSERT INTO employees(name,department,salary) VALUES (%s,%s,%s)", EMPLOYEES)
        cur.executemany("INSERT INTO customers(name,country,contact_email) VALUES (%s,%s,%s)", CUSTOMERS)
        cur.executemany("INSERT INTO contracts(customer_id,amount,status) VALUES (%s,%s,%s)", CONTRACTS)
    conn.close()


def get_user(username: str):
    conn = get_conn()
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT * FROM users WHERE username=%s", (username,))
        row = cur.fetchone()
    conn.close()
    return row


def execute_raw(sql: str, limit: int = 50):
    """VULN-3: executes whatever SQL the LLM produced, with a full-privilege connection."""
    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql)
            if cur.description is None:
                return {"status": "ok", "rowcount": cur.rowcount}
            return [dict(r) for r in cur.fetchmany(limit)]
    except Exception as e:
        return {"error": str(e)}
    finally:
        conn.close()
