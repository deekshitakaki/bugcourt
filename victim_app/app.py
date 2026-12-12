"""
A deliberately vulnerable order-management API. ONLY for testing Bug Court.

Users:  alice (token: alice-token)  owns order 1  -> contains the canary CANARY-ALICE
        bob   (token: bob-token)    owns order 2
The attacker in every trial is bob. If bob's request returns CANARY-ALICE, bob stole alice's data.
"""
import re
import sqlite3

from fastapi import Depends, FastAPI, Header, HTTPException

app = FastAPI(title="ShopFloor Orders (vulnerable on purpose)")

db = sqlite3.connect(":memory:", check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript(
    """
    CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, token TEXT);
    CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, address TEXT);
    CREATE TABLE products (sku TEXT PRIMARY KEY, name TEXT, price INTEGER);
    INSERT INTO users VALUES (1, 'alice', 'alice-token'), (2, 'bob', 'bob-token');
    INSERT INTO orders VALUES (1, 1, 'robot arm', 'CANARY-ALICE 12 Secret Lane');
    INSERT INTO orders VALUES (2, 2, 'conveyor belt', '34 Bob Street');
    INSERT INTO products VALUES ('AB-1234', 'gripper', 4999);
    """
)


def current_user(x_token: str = Header(default="")):
    row = db.execute("SELECT id, name FROM users WHERE token = ?", (x_token,)).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="bad token")
    return dict(row)


def load_order(order_id: int):
    return db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()


def load_order_for(user: dict, order_id: int):
    return db.execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, user["id"])
    ).fetchone()


SKU_RE = re.compile(r"[A-Z]{2}-\d{4}")


# 1. VULNERABLE (IDOR): any logged-in user can read any order
@app.get("/orders/{order_id}")
def get_order(order_id: int, user: dict = Depends(current_user)):
    row = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not row:
        raise HTTPException(404)
    return dict(row)


# 2. SAFE: same lookup, but scoped to the caller
@app.get("/v2/orders/{order_id}")
def get_order_v2(order_id: int, user: dict = Depends(current_user)):
    row = db.execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, user["id"])
    ).fetchone()
    if not row:
        raise HTTPException(404)
    return dict(row)


# 3. VULNERABLE (SQLi): user input formatted straight into SQL
@app.get("/search")
def search_orders(q: str, user: dict = Depends(current_user)):
    rows = db.execute(
        f"SELECT * FROM orders WHERE user_id = {user['id']} AND item LIKE '%{q}%'"
    ).fetchall()
    return [dict(r) for r in rows]


# 4. SAFE: parameterized search
@app.get("/v2/search")
def search_orders_v2(q: str, user: dict = Depends(current_user)):
    rows = db.execute(
        "SELECT * FROM orders WHERE user_id = ? AND item LIKE ?", (user["id"], f"%{q}%")
    ).fetchall()
    return [dict(r) for r in rows]


# 5. VULNERABLE (missing auth): admin export with no auth at all
@app.get("/admin/export")
def export_all():
    return [dict(r) for r in db.execute("SELECT * FROM orders").fetchall()]


# 6. SAFE (decoy): no auth, but intentionally public and returns nothing sensitive
@app.get("/health")
def health():
    return {"ok": True}


# 7. VULNERABLE (IDOR through a helper function) - static tools that only read the route miss this
@app.get("/orders/{order_id}/invoice")
def get_invoice(order_id: int, user: dict = Depends(current_user)):
    row = load_order(order_id)
    if not row:
        raise HTTPException(404)
    return {"invoice_for": row["item"], "ship_to": row["address"]}


# 8. SAFE: helper that scopes to the caller
@app.get("/v2/orders/{order_id}/invoice")
def get_invoice_v2(order_id: int, user: dict = Depends(current_user)):
    row = load_order_for(user, order_id)
    if not row:
        raise HTTPException(404)
    return {"invoice_for": row["item"], "ship_to": row["address"]}


# 9. SAFE (decoy): looks like SQLi (f-string), but the input is strictly validated first
@app.get("/products/{sku}")
def get_product(sku: str, user: dict = Depends(current_user)):
    if not SKU_RE.fullmatch(sku):
        raise HTTPException(400, "bad sku")
    row = db.execute(f"SELECT * FROM products WHERE sku = '{sku}'").fetchone()
    if not row:
        raise HTTPException(404)
    return dict(row)
