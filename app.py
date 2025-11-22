from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime

app = Flask(__name__)
app.secret_key = "supersecretkey"                # keep stable while developing
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///hotel.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db = SQLAlchemy(app)

# -----------------------
# Models
# -----------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(300), nullable=False)
    role = db.Column(db.String(50), default="user")  # "user" or "admin"
    name = db.Column(db.String(150))
    email = db.Column(db.String(200))

class Booking(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=False)
    room_type = db.Column(db.String(50), nullable=False)
    check_in = db.Column(db.String(10), nullable=False)   # YYYY-MM-DD
    check_out = db.Column(db.String(10), nullable=False)  # YYYY-MM-DD
    nights = db.Column(db.Integer, nullable=False)
    price_per_night = db.Column(db.Integer, nullable=False)
    total_price = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# -----------------------
# Admin session counter
# -----------------------
active_admin_sessions = 0

# -----------------------
# Helpers
# -----------------------
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return wrapper

def nights_and_total(check_in_str, check_out_str, room_type):
    fmt = "%Y-%m-%d"
    start = datetime.strptime(check_in_str, fmt)
    end = datetime.strptime(check_out_str, fmt)
    nights = (end - start).days
    if nights <= 0:
        raise ValueError("Check-out must be after check-in")
    rates = {"Single": 50, "Double": 80, "Suite": 120}
    price_per_night = rates.get(room_type, 50)
    total = nights * price_per_night
    return nights, price_per_night, total

# -----------------------
# Create DB + default admin (only once)
# -----------------------
with app.app_context():
    db.create_all()
    admin = User.query.filter_by(username="admin").first()
    if not admin:
        admin = User(
            username="admin",
            password=generate_password_hash("admin123"),
            role="admin",
            name="Administrator"
        )
        db.session.add(admin)
        db.session.commit()
        print("Created default admin -> username=admin password=admin123")

# -----------------------
# Routes
# -----------------------
@app.route("/")
def home():
    return render_template("home.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        name = request.form.get("name") or None
        email = request.form.get("email") or None

        if User.query.filter_by(username=username).first():
            flash("Username already exists", "error")
            return render_template("register.html")

        u = User(username=username, password=generate_password_hash(password), name=name, email=email)
        db.session.add(u)
        db.session.commit()
        flash("Registered. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    global active_admin_sessions

    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        user = User.query.filter_by(username=username).first()

        if user and check_password_hash(user.password, password):

            already_logged_in = "user_id" in session

            # Set session
            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role

            # Admin session counter (ONLY increments when admin logs in fresh)
            if user.role == "admin" and not already_logged_in:
                active_admin_sessions += 1
                session["is_admin_active"] = True

            # Admin → straight to admin panel (NO dashboard)
            if user.role == "admin":
                return redirect(url_for("admin_panel"))

            # Normal user
            return redirect(url_for("dashboard"))

        flash("Invalid credentials", "error")
        return render_template("login.html")

    return render_template("login.html")

@app.route("/logout")
def logout():
    global active_admin_sessions
    if session.get("is_admin_active"):
        active_admin_sessions = max(0, active_admin_sessions - 1)
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
@login_required
def dashboard():
    # Admins cannot access dashboard
    if session.get("role") == "admin":
        return redirect(url_for("admin_panel"))

    user_id = session["user_id"]
    bookings = Booking.query.filter_by(user_id=user_id).order_by(Booking.created_at.desc()).all()
    return render_template("dashboard.html", bookings=bookings)

@app.route("/book", methods=["GET", "POST"])
@login_required
def book():
    # Admin should not book
    if session.get("role") == "admin":
        return redirect(url_for("admin_panel"))

    if request.method == "POST":
        room_type = request.form["room_type"]
        check_in = request.form["check_in"]
        check_out = request.form["check_out"]

        try:
            nights, ppn, total = nights_and_total(check_in, check_out, room_type)
        except Exception as e:
            flash(str(e), "error")
            return render_template("book.html")

        b = Booking(
            user_id=session["user_id"],
            room_type=room_type,
            check_in=check_in,
            check_out=check_out,
            nights=nights,
            price_per_night=ppn,
            total_price=total
        )
        db.session.add(b)
        db.session.commit()
        flash(f"Booked {room_type} for {nights} nights. Total: ${total}", "success")
        return redirect(url_for("dashboard"))

    return render_template("book.html")

@app.route("/booking/<int:booking_id>/edit", methods=["GET", "POST"])
@login_required
def edit_booking(booking_id):
    b = Booking.query.get_or_404(booking_id)

    # Only owner or admin can edit
    if session.get("role") != "admin" and b.user_id != session["user_id"]:
        abort(403)

    if request.method == "POST":
        room_type = request.form["room_type"]
        check_in = request.form["check_in"]
        check_out = request.form["check_out"]

        try:
            nights, ppn, total = nights_and_total(check_in, check_out, room_type)
        except Exception as e:
            flash(str(e), "error")
            return render_template("edit_booking.html", booking=b)

        b.room_type = room_type
        b.check_in = check_in
        b.check_out = check_out
        b.nights = nights
        b.price_per_night = ppn
        b.total_price = total
        db.session.commit()
        flash("Booking updated", "success")

        if session.get("role") == "admin":
            return redirect(url_for("admin_panel"))
        return redirect(url_for("dashboard"))

    return render_template("edit_booking.html", booking=b)

# DELETE route: ONLY admin can delete bookings
@app.route("/booking/<int:booking_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_booking(booking_id):
    b = Booking.query.get_or_404(booking_id)
    db.session.delete(b)
    db.session.commit()
    flash("Booking deleted", "success")
    return redirect(url_for("admin_panel"))

@app.route("/admin")
@login_required
@admin_required
def admin_panel():
    users = User.query.order_by(User.username).all()
    bookings = Booking.query.order_by(Booking.created_at.desc()).all()
    return render_template("admin.html", users=users, bookings=bookings, active_admins=active_admin_sessions)

# -----------------------
# Run
# -----------------------
if __name__ == "__main__":
    app.run(debug=True)