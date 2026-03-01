from flask import Flask, render_template, request, redirect, session, flash, url_for
import sqlite3
import bcrypt
from flask_mail import Mail, Message
from itsdangerous import URLSafeTimedSerializer

app = Flask(__name__)
app.secret_key = "super_secret_key"

# ------------------ EMAIL CONFIG ------------------
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'yourmail@gmail.com'  # CHANGE THIS
app.config['MAIL_PASSWORD'] = 'password'    # CHANGE THIS

mail = Mail(app)
serializer = URLSafeTimedSerializer(app.secret_key)

# ------------------ DATABASE INIT ------------------
def init_db():
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            email TEXT UNIQUE,
            password BLOB,
            attempts INTEGER DEFAULT 0,
            locked INTEGER DEFAULT 0,
            verified INTEGER DEFAULT 0,
            role TEXT DEFAULT 'user'
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()

init_db()

# ------------------ HELPER FUNCTION ------------------
def log_action(username, action):
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("INSERT INTO logs (username, action) VALUES (?, ?)", (username, action))
    conn.commit()
    conn.close()

# ------------------ ROUTES ------------------

@app.route('/')
def home():
    return redirect('/login')

# ------------------ REGISTER ------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = bcrypt.hashpw(request.form['password'].encode(), bcrypt.gensalt())

        try:
            conn = sqlite3.connect("database.db")
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                (username, email, password)
            )
            conn.commit()
            conn.close()

            # Send Email Verification
            token = serializer.dumps(email, salt='email-confirm')
            link = url_for('verify_email', token=token, _external=True)

            msg = Message(
                'Verify Your Email - SecureAuth Pro',
                sender=app.config['MAIL_USERNAME'],
                recipients=[email]
            )
            msg.body = f'Click this link to verify your account:\n\n{link}'
            mail.send(msg)

            flash("Registration successful! Check your email to verify.", "success")
            return redirect('/login')

        except sqlite3.IntegrityError:
            flash("Username or Email already exists!", "danger")

        except Exception as e:
            flash(f"Error: {e}", "danger")

    return render_template("register.html")

# ------------------ EMAIL VERIFY ------------------
@app.route('/verify/<token>')
def verify_email(token):
    try:
        email = serializer.loads(token, salt='email-confirm', max_age=3600)
        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET verified=1 WHERE email=?", (email,))
        conn.commit()
        conn.close()

        flash("Email verified successfully!", "success")

    except Exception:
        flash("Verification link expired or invalid!", "danger")

    return redirect('/login')

# ------------------ LOGIN ------------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username=?", (username,))
        user = cursor.fetchone()

        if user:
            if user[5] == 1:
                flash("Account locked due to multiple failed attempts!", "danger")
                return redirect('/login')

            if bcrypt.checkpw(password.encode(), user[3]):
                if user[6] == 0:
                    flash("Please verify your email first!", "warning")
                    return redirect('/login')

                session['user'] = username
                cursor.execute("UPDATE users SET attempts=0 WHERE username=?", (username,))
                conn.commit()
                conn.close()

                log_action(username, "Login")
                return redirect('/dashboard')

            else:
                attempts = user[4] + 1
                if attempts >= 3:
                    cursor.execute("UPDATE users SET locked=1 WHERE username=?", (username,))
                    flash("Account locked after 3 failed attempts!", "danger")
                else:
                    cursor.execute("UPDATE users SET attempts=? WHERE username=?", (attempts, username))
                    flash(f"Invalid credentials ({attempts}/3)", "warning")

                conn.commit()
                conn.close()
        else:
            flash("User not found!", "danger")

    return render_template("login.html")

# ------------------ DASHBOARD ------------------
@app.route('/dashboard')
def dashboard():
    if 'user' in session:
        return render_template("dashboard.html", user=session['user'])
    return redirect('/login')

# ------------------ ADMIN ------------------
@app.route('/admin')
def admin():
    if 'user' in session:
        conn = sqlite3.connect('database.db', timeout=10)
        cursor = conn.cursor()
        cursor.execute("SELECT role FROM users WHERE username=?", (session['user'],))
        role = cursor.fetchone()[0]

        if role == 'admin':
            cursor.execute("SELECT * FROM logs")
            logs = cursor.fetchall()
            conn.close()
            return render_template("admin.html", logs=logs)

        conn.close()

    return redirect('/dashboard')

# ------------------ PASSWORD RESET REQUEST ------------------
@app.route('/reset_request', methods=['GET', 'POST'])
def reset_request():
    if request.method == 'POST':
        email = request.form['email']

        try:
            token = serializer.dumps(email, salt='password-reset')
            link = url_for('reset_password', token=token, _external=True)

            msg = Message(
                'Password Reset - SecureAuth Pro',
                sender=app.config['MAIL_USERNAME'],
                recipients=[email]
            )
            msg.body = f'Reset your password using this link:\n\n{link}'
            mail.send(msg)

            flash("Password reset link sent to email!", "info")
            return redirect('/login')

        except Exception as e:
            flash(f"Error: {e}", "danger")

    return render_template("reset_request.html")

# ------------------ RESET PASSWORD ------------------
@app.route('/reset/<token>', methods=['GET', 'POST'])
def reset_password(token):
    try:
        email = serializer.loads(token, salt='password-reset', max_age=3600)
    except Exception:
        flash("Reset link expired or invalid!", "danger")
        return redirect('/login')

    if request.method == 'POST':
        new_pass = bcrypt.hashpw(request.form['password'].encode(), bcrypt.gensalt())

        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET password=? WHERE email=?", (new_pass, email))
        conn.commit()
        conn.close()

        flash("Password updated successfully!", "success")
        return redirect('/login')

    return render_template("reset_password.html")

# ------------------ LOGOUT ------------------
@app.route('/logout')
def logout():
    if 'user' in session:
        log_action(session['user'], "Logout")

    session.pop('user', None)
    flash("Logged out successfully!", "success")
    return redirect('/login')

# ------------------ RUN ------------------
if __name__ == "__main__":
    app.run(debug=True)