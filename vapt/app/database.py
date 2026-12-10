"""SQLite schema and seed data for the FleetSec demo app.

Passwords are stored in plaintext on purpose: it makes the SQL injection
(V01) data-extraction PoC and the PII logging (V08) finding concrete.
Plaintext storage is itself a defect and is called out in the report, but
it is outside the ten tracked findings.
"""
import os
import sqlite3

from .config import DB_PATH


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


SCHEMA = """
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS orders;

CREATE TABLE users (
    id       INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    email    TEXT NOT NULL,
    password TEXT NOT NULL,
    cedula   TEXT NOT NULL,
    role     TEXT NOT NULL DEFAULT 'user'
);

CREATE TABLE products (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL,
    price REAL NOT NULL
);

CREATE TABLE orders (
    id      INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    item    TEXT NOT NULL,
    total   REAL NOT NULL,
    address TEXT NOT NULL
);
"""

USERS = [
    (1, "alice", "alice@fleetsec.co", "Alice#2024", "1012345678", "user"),
    (2, "bob", "bob@fleetsec.co", "Bob#Secret9", "1023456789", "user"),
    (3, "admin", "admin@fleetsec.co", "S3cr3t-Admin!", "900900900", "admin"),
]

PRODUCTS = [
    (1, "GPS Tracker FS-100", 120.0),
    (2, "Dashcam FS-Cam", 89.5),
    (3, "Fleet Relay Module", 45.0),
]

ORDERS = [
    (1, 1, "GPS Tracker FS-100", 120.0, "Calle 1 #2-3, Bogota"),
    (2, 2, "Dashcam FS-Cam", 89.5, "Carrera 9 #10-11, Medellin"),
    (3, 3, "Fleet Relay Module", 45.0, "Av Siempre Viva 742, Lima"),
]


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db()
    try:
        conn.executescript(SCHEMA)
        conn.executemany(
            "INSERT INTO users VALUES (?,?,?,?,?,?)", USERS
        )
        conn.executemany("INSERT INTO products VALUES (?,?,?)", PRODUCTS)
        conn.executemany("INSERT INTO orders VALUES (?,?,?,?,?)", ORDERS)
        conn.commit()
    finally:
        conn.close()
