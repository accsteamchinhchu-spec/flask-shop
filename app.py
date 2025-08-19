import os, sqlite3
from datetime import datetime
from functools import wraps
from flask import (
    Flask, g, request, session, redirect, url_for, flash,
    render_template_string, send_from_directory, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# ======================= CONFIG =======================
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH   = os.path.join(BASE_DIR, "shop.db")
UPLOADS   = os.path.join(BASE_DIR, "uploads")
ALLOWED   = {"png","jpg","jpeg","gif","webp"}

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret"
app.config["UPLOAD_FOLDER"] = UPLOADS
os.makedirs(UPLOADS, exist_ok=True)

# ======================= DB ===========================
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_e):
    db = g.pop("db", None)
    if db: db.close()

def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS settings(
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS products(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        price REAL NOT NULL,
        description TEXT,
        image_path TEXT,
        qr_path TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        from_user INTEGER,   -- NULL = admin
        to_user   INTEGER,   -- NULL = admin
        content   TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)
    # admin mặc định
    if not db.execute("SELECT 1 FROM users WHERE username='admin'").fetchone():
        db.execute("INSERT INTO users(username,password_hash,is_admin) VALUES(?,?,1)",
                   ("admin", generate_password_hash("admin123")))
    # settings mặc định
    defaults = {
        "announcement": "Chào mừng bạn đến với shop!",
        "shop_description": "Shop bán key online.",
        "transfer_note": "Nội dung chuyển: {{id}}"
    }
    for k,v in defaults.items():
        if not db.execute("SELECT 1 FROM settings WHERE key=?", (k,)).fetchone():
            db.execute("INSERT INTO settings(key,value) VALUES(?,?)", (k,v))
    db.commit()

# ======================= HELPERS ======================
def current_user():
    if "uid" not in session: return None
    u = get_db().execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
    if not u: return None
    u = dict(u)
    u["display_id"] = f"{u['id']:05d}"  # 00001
    return u

def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not current_user():
            flash("Vui lòng đăng nhập.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*a, **kw)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        u = current_user()
        if not u or not u["is_admin"]:
            abort(403)
        return f(*a, **kw)
    return wrapper

def allowed_file(name: str) -> bool:
    return "." in name and name.rsplit(".",1)[1].lower() in ALLOWED

def save_upload(fs):
    if not fs or not fs.filename: return None
    if not allowed_file(fs.filename):
        flash("File không hợp lệ (png/jpg/jpeg/gif/webp).", "danger")
        return None
    fname = datetime.now().strftime("%Y%m%d%H%M%S_") + secure_filename(fs.filename)
    path  = os.path.join(app.config["UPLOAD_FOLDER"], fname)
    fs.save(path)
    return fname

def render_page(title, body, **ctx):
    base = r"""
<!doctype html>
<html lang="vi"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }}</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
<style>
  body { background:#0f1222; color:#e9ecf1; }
  .card { border:0; border-radius:16px; overflow:hidden; box-shadow:0 8px 24px rgba(0,0,0,.25); }
  .navbar { box-shadow:0 2px 12px rgba(0,0,0,.25); }
  .form-control, .btn { border-radius:10px; }
  a { text-decoration:none; }
</style>
</head><body>
<nav class="navbar navbar-expand-lg navbar-dark bg-primary">
  <div class="container">
    <a class="navbar-brand fw-bold" href="{{ url_for('index') }}">🏪 Đạt bán key</a>
    <div class="ms-auto d-flex align-items-center gap-2">
      {% if user %}
        <span class="text-white">Xin chào, <b>{{user['username']}}</b> (ID: {{user['display_id']}})</span>
        {% if user['is_admin'] %}<a class="btn btn-sm btn-warning" href="{{ url_for('admin') }}">Quản trị</a>{% endif %}
        <a class="btn btn-sm btn-danger" href="{{ url_for('logout') }}">Đăng xuất</a>
      {% else %}
        <a class="btn btn-sm btn-light" href="{{ url_for('login') }}">Đăng nhập</a>
        <a class="btn btn-sm btn-success" href="{{ url_for('register') }}">Đăng ký</a>
      {% endif %}
    </div>
  </div>
</nav>
<div class="container py-4">
  {% with msgs = get_flashed_messages(with_categories=true) %}
    {% for cat, m in msgs %}
      <div class="alert alert-{{cat}}">{{ m }}</div>
    {% endfor %}
  {% endwith %}
  """ + body + """
  <footer class="text-center mt-4"><small>© {{ datetime.utcnow().year }} Đạt bán key</small></footer>
</div>
</body></html>
"""
    # CHỈ truyền user ở đây, các chỗ gọi render_page KHÔNG truyền user nữa
    return render_template_string(base, title=title, user=current_user(), datetime=datetime, **ctx)

# =================== STATIC UPLOADS ===================
@app.route("/uploads/<path:filename>")
def uploads(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)

# =================== AUTH =============================
@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        u = request.form["username"].strip()
        p = request.form["password"]
        if not u or not p:
            flash("Thiếu thông tin.", "danger")
        else:
            try:
                get_db().execute(
                    "INSERT INTO users(username,password_hash) VALUES(?,?)",
                    (u, generate_password_hash(p))
                )
                get_db().commit()
                flash("Đăng ký thành công, đăng nhập ngay.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Tên đăng nhập đã tồn tại.", "danger")
    return render_page("Đăng ký", """
    <div class="row justify-content-center">
      <div class="col-md-5">
        <div class="card bg-light text-dark p-4">
          <h3 class="mb-3">Đăng ký</h3>
          <form method="post">
            <input class="form-control mb-2" name="username" placeholder="Tên đăng nhập" required>
            <input class="form-control mb-3" type="password" name="password" placeholder="Mật khẩu" required>
            <button class="btn btn-success w-100">Tạo tài khoản</button>
          </form>
        </div>
      </div>
    </div>
    """)

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u = request.form["username"].strip()
        p = request.form["password"]
        row = get_db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if row and check_password_hash(row["password_hash"], p):
            session["uid"] = row["id"]
            flash("Đăng nhập thành công.", "success")
            return redirect(request.args.get("next") or url_for("index"))
        flash("Sai tài khoản hoặc mật khẩu.", "danger")
    return render_page("Đăng nhập", """
    <div class="row justify-content-center">
      <div class="col-md-5">
        <div class="card bg-light text-dark p-4">
          <h3 class="mb-3">Đăng nhập</h3>
          <form method="post">
            <input class="form-control mb-2" name="username" placeholder="Tên đăng nhập" required>
            <input class="form-control mb-3" type="password" name="password" placeholder="Mật khẩu" required>
            <button class="btn btn-primary w-100">Đăng nhập</button>
          </form>
        </div>
      </div>
    </div>
    """)

@app.route("/logout")
def logout():
    session.pop("uid", None)
    flash("Đã đăng xuất.", "info")
    return redirect(url_for("index"))

# =================== HOME / BUY =======================
@app.route("/")
def index():
    db = get_db()
    page = int(request.args.get("page", 1))
    per  = 6
    offs = (page-1)*per
    prods = db.execute("SELECT * FROM products ORDER BY id DESC LIMIT ? OFFSET ?", (per,offs)).fetchall()
    total = db.execute("SELECT COUNT(*) c FROM products").fetchone()["c"]
    pages = (total // per) + (1 if total % per else 0)
    ann = db.execute("SELECT value FROM settings WHERE key='announcement'").fetchone()["value"]
    desc= db.execute("SELECT value FROM settings WHERE key='shop_description'").fetchone()["value"]
    # inbox user
    inbox=[]
    if current_user():
        inbox = db.execute("SELECT * FROM messages WHERE to_user=? ORDER BY id DESC", (current_user()["id"],)).fetchall()
    return render_page("Trang chủ", """
    <div class="row g-3">
      <div class="col-lg-8"><div class="card bg-secondary p-3">{{ ann }}</div></div>
      <div class="col-lg-4">
        <div class="d-grid gap-2">
          {% if user %}
            <a class="btn btn-info" href="{{ url_for('message_admin') }}">Gửi tin cho admin</a>
          {% endif %}
          {% if inbox %}
            <div class="card bg-info text-dark p-3">
              <h6 class="mb-2">Tin nhắn cho bạn</h6>
              <ul class="mb-0">
                {% for m in inbox %}
                  <li>{{ m['content'] }} <small class="text-muted">({{ m['created_at'] }})</small></li>
                {% endfor %}
              </ul>
            </div>
          {% endif %}
        </div>
      </div>
    </div>

    <div class="row row-cols-1 row-cols-md-3 g-3 mt-1">
      {% for p in prods %}
        <div class="col">
          <div class="card bg-light text-dark h-100">
            {% if p['image_path'] %}<img src="{{ url_for('uploads', filename=p['image_path']) }}" class="card-img-top">{% endif %}
            <div class="p-3">
              <h5 class="mb-1">#{{ p['id'] }} — {{ p['name'] }}</h5>
              <div class="small text-muted mb-2">{{ p['description'] or '' }}</div>
              <div class="d-flex align-items-center justify-content-between">
                <b>{{ '%.0f'|format(p['price']) }}₫</b>
                <a class="btn btn-sm btn-primary" href="{{ url_for('buy', pid=p['id']) }}">Mua</a>
              </div>
            </div>
          </div>
        </div>
      {% endfor %}
    </div>

    {% if pages>1 %}
    <nav class="mt-3"><ul class="pagination">
      {% for i in range(1,pages+1) %}
        <li class="page-item {% if i==page %}active{% endif %}"><a class="page-link" href="?page={{i}}">{{i}}</a></li>
      {% endfor %}
    </ul></nav>
    {% endif %}

    <div class="card bg-secondary p-3 mt-3">{{ desc }}</div>
    """, prods=prods, ann=ann, desc=desc, page=page, pages=pages, inbox=inbox)

@app.route("/buy/<int:pid>")
@login_required
def buy(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not p: abort(404)
    note = db.execute("SELECT value FROM settings WHERE key='transfer_note'").fetchone()["value"]
    text = note.replace("{{id}}", current_user()["display_id"])
    return render_page("Mua sản phẩm", """
    <div class="card bg-light text-dark p-3">
      <h5 class="mb-2">Mua: {{ p['name'] }} — <b>{{ '%.0f'|format(p['price']) }}₫</b></h5>
      {% if p['qr_path'] %}
        <p>Quét mã QR để thanh toán:</p>
        <img src="{{ url_for('uploads', filename=p['qr_path']) }}" class="img-fluid mb-2">
      {% else %}
        <p>Chưa có QR thanh toán.</p>
      {% endif %}
      <p class="mb-0"><b>{{ text }}</b></p>
      <a class="btn btn-secondary mt-3" href="{{ url_for('index') }}">← Quay lại</a>
    </div>
    """, p=p, text=text)

# ================ USER → ADMIN MESSAGE =================
@app.route("/message_admin", methods=["GET","POST"])
@login_required
def message_admin():
    db = get_db()
    if request.method == "POST":
        content = request.form["content"].strip()
        if content:
            db.execute("INSERT INTO messages(from_user,to_user,content) VALUES(?,?,?)",
                       (current_user()["id"], None, content))
            db.commit()
            flash("Đã gửi tin cho admin.", "success")
            return redirect(url_for("index"))
    # hội thoại 1-1 user ↔ admin
    conv = db.execute("""
        SELECT * FROM messages
        WHERE (from_user=? AND to_user IS NULL) OR (from_user IS NULL AND to_user=?)
        ORDER BY id DESC
    """, (current_user()["id"], current_user()["id"])).fetchall()
    return render_page("Gửi tin cho admin", """
    <div class="card bg-light text-dark p-3">
      <h5 class="mb-3">Hội thoại với admin</h5>
      <ul>
        {% for m in conv %}
          <li>
            {% if m['from_user'] %}<b>Bạn:</b>{% else %}<b>Admin:</b>{% endif %}
            {{ m['content'] }} <small class="text-muted">({{ m['created_at'] }})</small>
          </li>
        {% endfor %}
      </ul>
      <form method="post" class="mt-2">
        <textarea name="content" class="form-control mb-2" placeholder="Nội dung…" required></textarea>
        <button class="btn btn-primary">Gửi</button>
        <a class="btn btn-secondary" href="{{ url_for('index') }}">Quay lại</a>
      </form>
    </div>
    """, conv=conv)

# ====================== ADMIN =========================
@app.route("/admin", methods=["GET","POST"])
@admin_required
def admin():
    db = get_db()
    # lưu cấu hình shop
    if request.method == "POST" and request.form.get("action") == "save_settings":
        db.execute("REPLACE INTO settings(key,value) VALUES('announcement',?)", (request.form["announcement"],))
        db.execute("REPLACE INTO settings(key,value) VALUES('shop_description',?)", (request.form["shop_description"],))
        db.execute("REPLACE INTO settings(key,value) VALUES('transfer_note',?)", (request.form["transfer_note"],))
        db.commit()
        flash("Đã lưu cấu hình shop.", "success")
        return redirect(url_for("admin"))

    ann  = db.execute("SELECT value FROM settings WHERE key='announcement'").fetchone()["value"]
    desc = db.execute("SELECT value FROM settings WHERE key='shop_description'").fetchone()["value"]
    note = db.execute("SELECT value FROM settings WHERE key='transfer_note'").fetchone()["value"]

    # tìm user theo ID hoặc tên
    q = request.args.get("q","").strip()
    if q:
        users = db.execute("SELECT * FROM users WHERE id=? OR username LIKE ?", (q, f"%{q}%")).fetchall()
    else:
        users = db.execute("SELECT * FROM users ORDER BY id").fetchall()

    prods = db.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    last_msgs = db.execute("""
        SELECT m.*, u.username FROM messages m
        LEFT JOIN users u ON u.id = m.from_user
        WHERE to_user IS NULL
        ORDER BY m.id DESC LIMIT 20
    """).fetchall()

    return render_page("Quản trị", """
    <div class="row g-3">
      <div class="col-lg-6">
        <div class="card bg-light text-dark p-3">
          <h5 class="mb-3">Cấu hình shop</h5>
          <form method="post">
            <input type="hidden" name="action" value="save_settings">
            <label class="form-label">Thông báo</label>
            <textarea name="announcement" class="form-control mb-2" rows="2">{{ ann }}</textarea>
            <label class="form-label">Mô tả shop</label>
            <textarea name="shop_description" class="form-control mb-2" rows="3">{{ desc }}</textarea>
            <label class="form-label">Nội dung chuyển (dùng {{'{{id}}'}} để chèn ID user)</label>
            <input name="transfer_note" class="form-control mb-3" value="{{ note }}">
            <button class="btn btn-primary">Lưu</button>
          </form>
        </div>

        <div class="card bg-light text-dark p-3 mt-3">
          <h5 class="mb-2">Tin nhắn mới (user → admin)</h5>
          {% if last_msgs %}
            <ul class="mb-0">
              {% for m in last_msgs %}
                <li>
                  <span class="badge text-bg-secondary me-2">UID {{'%05d'|format(m['from_user'] or 0)}}</span>
                  {{ m['content'] }}
                  <small class="text-muted">({{ m['created_at'] }})</small>
                  {% if m['from_user'] %}
                    <a class="btn btn-sm btn-outline-primary ms-2" href="{{ url_for('admin_messages', uid=m['from_user']) }}">Xem hội thoại</a>
                  {% endif %}
                </li>
              {% endfor %}
            </ul>
          {% else %}<div class="text-muted">Chưa có tin nhắn.</div>{% endif %}
        </div>
      </div>

      <div class="col-lg-6">
        <div class="card bg-light text-dark p-3">
          <div class="d-flex justify-content-between align-items-center">
            <h5 class="mb-3">Người dùng</h5>
            <form method="get" class="d-flex gap-2">
              <input name="q" value="{{ request.args.get('q','') }}" class="form-control form-control-sm" placeholder="Tìm ID hoặc tên">
              <button class="btn btn-sm btn-outline-primary">Tìm</button>
            </form>
          </div>
          <ul class="mb-2">
            {% for u in users %}
              <li class="mb-1">
                #{{ '%05d'|format(u['id']) }} — {{ u['username'] }}
                {% if u['is_admin'] %}
                  <span class="badge text-bg-warning">admin</span>
                {% else %}
                  <a class="btn btn-sm btn-danger" href="{{ url_for('delete_user', uid=u['id']) }}">Xoá</a>
                {% endif %}
                <a class="btn btn-sm btn-info" href="{{ url_for('admin_messages', uid=u['id']) }}">Hội thoại</a>
              </li>
            {% endfor %}
          </ul>
        </div>

        <div class="card bg-light text-dark p-3 mt-3">
          <div class="d-flex justify-content-between align-items-center">
            <h5 class="mb-3">Sản phẩm</h5>
            <a class="btn btn-sm btn-success" href="{{ url_for('add_product') }}">+ Thêm</a>
          </div>
          <ul class="mb-0">
            {% for p in prods %}
              <li class="mb-1">
                #{{ p['id'] }} — {{ p['name'] }} ({{ '%.0f'|format(p['price']) }}₫)
                <a class="btn btn-sm btn-warning" href="{{ url_for('edit_product', pid=p['id']) }}">Sửa</a>
                <a class="btn btn-sm btn-danger" href="{{ url_for('delete_product', pid=p['id']) }}">Xoá</a>
                <a class="btn btn-sm btn-outline-info" href="{{ url_for('buy', pid=p['id']) }}" target="_blank">Mua</a>
              </li>
            {% endfor %}
          </ul>
        </div>
      </div>
    </div>
    """, ann=ann, desc=desc, note=note, users=users, prods=prods, last_msgs=last_msgs)

@app.route("/admin/messages/<int:uid>", methods=["GET","POST"])
@admin_required
def admin_messages(uid):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not user: abort(404)
    if request.method == "POST":
        content = request.form["content"].strip()
        if content:
            db.execute("INSERT INTO messages(from_user,to_user,content) VALUES(NULL,?,?,?)",
                       (uid, content, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            db.commit()
            flash("Đã gửi tin cho user.", "success")
            return redirect(url_for("admin_messages", uid=uid))
    conv = db.execute("""
        SELECT * FROM messages
        WHERE (from_user=? AND to_user IS NULL) OR (from_user IS NULL AND to_user=?)
        ORDER BY id DESC
    """, (uid, uid)).fetchall()
    return render_page("Hội thoại với user", """
    <div class="card bg-light text-dark p-3">
      <h5 class="mb-3">Hội thoại: #{{ '%05d'|format(user['id']) }} — {{ user['username'] }}</h5>
      <ul>
        {% for m in conv %}
          <li>
            {% if m['from_user'] %}<b>User:</b>{% else %}<b>Admin:</b>{% endif %}
            {{ m['content'] }} <small class="text-muted">({{ m['created_at'] }})</small>
          </li>
        {% endfor %}
      </ul>
      <form method="post" class="mt-2">
        <textarea name="content" class="form-control mb-2" placeholder="Nhập nội dung…" required></textarea>
        <button class="btn btn-primary">Gửi</button>
        <a class="btn btn-secondary" href="{{ url_for('admin') }}">Quay lại</a>
      </form>
    </div>
    """, user=user, conv=conv)

@app.route("/admin/delete_user/<int:uid>")
@admin_required
def delete_user(uid):
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not row: abort(404)
    if row["is_admin"]:
        flash("Không thể xoá admin.", "danger")
    else:
        db.execute("DELETE FROM users WHERE id=?", (uid,))
        db.commit()
        flash("Đã xoá user.", "info")
    return redirect(url_for("admin"))

# =================== PRODUCT CRUD =====================
@app.route("/admin/products/new", methods=["GET","POST"])
@admin_required
def add_product():
    if request.method == "POST":
        name = request.form["name"].strip()
        price= float(request.form["price"])
        desc = request.form.get("description","").strip()
        img  = save_upload(request.files.get("image"))
        qr   = save_upload(request.files.get("qr"))
        get_db().execute(
            "INSERT INTO products(name,price,description,image_path,qr_path) VALUES(?,?,?,?,?)",
            (name, price, desc, img, qr)
        )
        get_db().commit()
        flash("Đã thêm sản phẩm.", "success")
        return redirect(url_for("admin"))
    return render_page("Thêm sản phẩm", """
    <div class="card bg-light text-dark p-3">
      <h5 class="mb-3">Thêm sản phẩm</h5>
      <form method="post" enctype="multipart/form-data">
        <input class="form-control mb-2" name="name" placeholder="Tên" required>
        <input class="form-control mb-2" type="number" step="0.01" name="price" placeholder="Giá" required>
        <textarea class="form-control mb-2" name="description" placeholder="Mô tả"></textarea>
        <label class="form-label">Ảnh hiển thị</label>
        <input class="form-control mb-2" type="file" name="image">
        <label class="form-label">QR thanh toán</label>
        <input class="form-control mb-3" type="file" name="qr">
        <button class="btn btn-success">Thêm</button>
        <a href="{{ url_for('admin') }}" class="btn btn-secondary">Quay lại</a>
      </form>
    </div>
    """)

@app.route("/admin/products/<int:pid>/edit", methods=["GET","POST"])
@admin_required
def edit_product(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not p: abort(404)
    if request.method == "POST":
        name = request.form["name"].strip()
        price= float(request.form["price"])
        desc = request.form.get("description","").strip()
        img  = p["image_path"]
        qr   = p["qr_path"]
        new_img = save_upload(request.files.get("image"))
        new_qr  = save_upload(request.files.get("qr"))
        if new_img: img = new_img
        if new_qr:  qr  = new_qr
        db.execute(
            "UPDATE products SET name=?,price=?,description=?,image_path=?,qr_path=? WHERE id=?",
            (name, price, desc, img, qr, pid)
        )
        db.commit()
        flash("Đã cập nhật sản phẩm.", "success")
        return redirect(url_for("admin"))
    return render_page("Sửa sản phẩm", """
    <div class="card bg-light text-dark p-3">
      <h5 class="mb-3">Sửa sản phẩm #{{ p['id'] }}</h5>
      <form method="post" enctype="multipart/form-data">
        <input class="form-control mb-2" name="name" value="{{ p['name'] }}" required>
        <input class="form-control mb-2" type="number" step="0.01" name="price" value="{{ p['price'] }}" required>
        <textarea class="form-control mb-2" name="description">{{ p['description'] or '' }}</textarea>
        <label class="form-label">Ảnh hiển thị (chọn file mới nếu muốn thay)</label>
        <input class="form-control mb-2" type="file" name="image">
        <label class="form-label">QR thanh toán (chọn file mới nếu muốn thay)</label>
        <input class="form-control mb-3" type="file" name="qr">
        <button class="btn btn-warning">Lưu</button>
        <a href="{{ url_for('admin') }}" class="btn btn-secondary">Quay lại</a>
      </form>
    </div>
    """, p=p)

@app.route("/admin/products/<int:pid>/delete")
@admin_required
def delete_product(pid):
    db = get_db()
    db.execute("DELETE FROM products WHERE id=?", (pid,))
    db.commit()
    flash("Đã xoá sản phẩm.", "info")
    return redirect(url_for("admin"))

# ======================= MAIN =========================
if __name__ == "__main__":
    with app.app_context():
        init_db()
    app.run(debug=True)
