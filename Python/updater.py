import ipaddress
import os
import time
import psycopg2
import requests
from psycopg2.extras import execute_values

FEED_URL = os.getenv("FEED_URL", "https://afta.gov.ir/uploads/IP/AFTA_IOC_IPs.txt")
OUT_FILE = os.getenv("OUT_FILE", "/data/blocklist.txt")
INTERVAL = int(os.getenv("INTERVAL", 3600))   
TTL_DAYS = int(os.getenv("TTL_DAYS", 7))      
KEEP_DAYS = int(os.getenv("KEEP_DAYS", 60))   


def connect():
    return psycopg2.connect(
        host=os.getenv("DB_HOST", "db"),
        dbname=os.getenv("DB_NAME", "blocklist"),
        user=os.getenv("DB_USER", "blocklist"),
        password=os.getenv("DB_PASSWORD", "blocklist"),
    )


def init_db(conn):
    with conn, conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS blocklist (
                cidr       CIDR PRIMARY KEY,
                first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
                last_seen  TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """)


def parse_line(line):
    line = line.split("#")[0].split(";")[0].strip()
    if not line:
        return None
    try:
        net = ipaddress.ip_network(line, strict=False) 
    except ValueError:
        return None
    if net.is_private or net.is_loopback or net.is_reserved or net.is_multicast or net.is_link_local:
        return None
    return str(net)


def fetch_feed():
    r = requests.get(FEED_URL, timeout=30)
    r.raise_for_status()
    items = set()
    for line in r.text.splitlines():
        item = parse_line(line)
        if item:
            items.add(item)
    return items


def save_to_db(conn, items):
    with conn, conn.cursor() as cur:
        execute_values(
            cur,
            """
            INSERT INTO blocklist (cidr) VALUES %s
            ON CONFLICT (cidr) DO UPDATE SET last_seen = now()
            """,
            [(i,) for i in items],
        )


def cleanup_db(conn):
    with conn, conn.cursor() as cur:
        cur.execute(
            "DELETE FROM blocklist WHERE last_seen < now() - make_interval(days => %s)",
            (TTL_DAYS + KEEP_DAYS,),
        )
        return cur.rowcount


def write_file(conn):
    with conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT cidr FROM blocklist
            WHERE last_seen > now() - make_interval(days => %s)
            ORDER BY cidr
            """,
            (TTL_DAYS,),
        )
        rows = [str(r[0]) for r in cur.fetchall()]
    tmp = OUT_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(rows) + ("\n" if rows else ""))
    os.replace(tmp, OUT_FILE)
    return len(rows)


def run():
    conn = connect()
    try:
        init_db(conn)
        try:
            items = fetch_feed()
            if items:
                save_to_db(conn, items)
                print(f"OK feed: {len(items)} entries")
            else:
                print("Feed empty, DB not updated")
        except Exception as e:
            print(f"FAIL feed: {e}")
        deleted = cleanup_db(conn)
        active = write_file(conn)
        print(f"Active in file: {active}, deleted from DB: {deleted}")
    finally:
        conn.close()


while True:
    try:
        run()
    except Exception as e:
        print(f"ERROR: {e}")
    time.sleep(INTERVAL)