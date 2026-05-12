"""
VULNERABLE PYTHON APPLICATION - FOR DEMO PURPOSES ONLY
This file contains intentional security vulnerabilities to demonstrate VulnScan.
DO NOT use this code in production!
"""
import os
import sys
import json
import hashlib
import pickle
import subprocess
import random
import yaml
import sqlite3
from flask import Flask, request, render_template_string, redirect, session, make_response

app = Flask(__name__)
app.secret_key = "hardcoded_secret_key_12345"  # VULN: Hardcoded secret

# ============================================================
# HARDCODED CREDENTIALS
# ============================================================
DATABASE_PASSWORD = "admin123!@#"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
STRIPE_KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
API_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"
SLACK_WEBHOOK = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"

DB_CONNECTION = "postgresql://admin:supersecret@db.example.com:5432/production"

# ============================================================
# SQL INJECTION
# ============================================================
def get_db():
    conn = sqlite3.connect("app.db")
    return conn

@app.route("/users")
def get_user():
    user_id = request.args.get("id")
    db = get_db()
    # VULN: SQL Injection - user input concatenated into query
    cursor = db.cursor()
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    return json.dumps(cursor.fetchall())

@app.route("/search")
def search():
    term = request.args.get("q")
    db = get_db()
    # VULN: SQL Injection via f-string
    cursor = db.cursor()
    cursor.execute(f"SELECT * FROM products WHERE name LIKE '%{term}%'")
    return json.dumps(cursor.fetchall())

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    db = get_db()
    cursor = db.cursor()
    # VULN: SQL injection via format string
    query = "SELECT * FROM users WHERE username='{}' AND password='{}'".format(username, password)
    cursor.execute(query)
    user = cursor.fetchone()
    if user:
        session["user"] = username
        return redirect("/dashboard")
    return "Invalid credentials", 401

# ============================================================
# COMMAND INJECTION
# ============================================================
@app.route("/ping")
def ping():
    host = request.args.get("host")
    # VULN: Command injection - user input in os.system
    os.system("ping -c 4 " + host)
    return "Ping complete"

@app.route("/lookup")
def dns_lookup():
    domain = request.args.get("domain")
    # VULN: Command injection via subprocess with shell=True
    result = subprocess.check_output("nslookup " + domain, shell=True)
    return result

@app.route("/convert")
def convert_file():
    filename = request.args.get("file")
    # VULN: Command injection
    os.popen("convert " + filename + " output.png")
    return "Converted"

# ============================================================
# CROSS-SITE SCRIPTING (XSS)
# ============================================================
@app.route("/greet")
def greet():
    name = request.args.get("name", "World")
    # VULN: Reflected XSS via render_template_string
    return render_template_string("<h1>Hello, " + name + "!</h1>")

@app.route("/profile/<username>")
def profile(username):
    # VULN: Stored XSS - user input rendered directly
    html = f"""
    <html>
    <body>
        <h1>Profile: {username}</h1>
        <div>Welcome back, {username}!</div>
    </body>
    </html>
    """
    return html

# ============================================================
# PATH TRAVERSAL
# ============================================================
@app.route("/download")
def download():
    filename = request.args.get("file")
    # VULN: Path traversal - user controls file path
    filepath = os.path.join("/uploads", filename)
    with open(filepath, "r") as f:
        return f.read()

@app.route("/read")
def read_file():
    path = request.args.get("path")
    # VULN: Direct file read with user input
    return open(path).read()

# ============================================================
# SERVER-SIDE REQUEST FORGERY (SSRF)
# ============================================================
import requests as http_requests

@app.route("/fetch")
def fetch_url():
    url = request.args.get("url")
    # VULN: SSRF - user controls the target URL
    response = http_requests.get(url)
    return response.text

@app.route("/proxy")
def proxy():
    target = request.args.get("target")
    # VULN: SSRF via proxy endpoint
    resp = http_requests.post(target, data=request.data)
    return resp.content

# ============================================================
# INSECURE DESERIALIZATION
# ============================================================
@app.route("/load", methods=["POST"])
def load_data():
    data = request.get_data()
    # VULN: Insecure deserialization with pickle
    obj = pickle.loads(data)
    return str(obj)

@app.route("/config")
def load_config():
    config_data = request.args.get("data")
    # VULN: Unsafe YAML loading
    config = yaml.load(config_data)
    return json.dumps(config)

# ============================================================
# WEAK CRYPTOGRAPHY
# ============================================================
@app.route("/hash", methods=["POST"])
def hash_password():
    password = request.form.get("password")
    # VULN: MD5 is cryptographically broken
    hashed = hashlib.md5(password.encode()).hexdigest()
    return {"hash": hashed}

@app.route("/verify")
def verify_hash():
    password = request.args.get("password")
    # VULN: SHA1 is deprecated for security use
    hashed = hashlib.sha1(password.encode()).hexdigest()
    return {"hash": hashed}

def generate_token():
    # VULN: Using random instead of secrets for security tokens
    return str(random.randint(100000, 999999))

def generate_session_id():
    # VULN: Predictable session ID
    return hashlib.md5(str(random.random()).encode()).hexdigest()

# ============================================================
# SECURITY MISCONFIGURATION
# ============================================================
app.config["DEBUG"] = True  # VULN: Debug mode in production

# VULN: SSL verification disabled
import urllib3
urllib3.disable_warnings()

@app.route("/api/data")
def api_data():
    # VULN: CORS allow all origins
    response = make_response(json.dumps({"data": "sensitive"}))
    response.headers["Access-Control-Allow-Origin"] = "*"
    return response

@app.route("/error")
def error_page():
    try:
        result = 1 / 0
    except Exception as e:
        # VULN: Verbose error message with stack trace
        import traceback
        return traceback.format_exc(), 500

# ============================================================
# AUTHENTICATION ISSUES
# ============================================================
@app.route("/admin")
def admin_panel():
    # VULN: Assert used for security check (stripped in optimized Python)
    assert session.get("is_admin") == True, "Not authorized"
    return "Admin Panel"

@app.route("/set-cookie")
def set_cookie():
    resp = make_response("Cookie set")
    # VULN: Cookie without secure/httponly flags
    resp.set_cookie("session_id", generate_session_id())
    return resp

@app.route("/jwt-verify")
def jwt_verify():
    import jwt as pyjwt
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    # VULN: JWT without verification
    data = pyjwt.decode(token, options={"verify_signature": False})
    return json.dumps(data)

# ============================================================
# CODE INJECTION
# ============================================================
@app.route("/eval", methods=["POST"])
def eval_code():
    expression = request.form.get("expr")
    # VULN: eval with user input
    result = eval(expression)
    return str(result)

@app.route("/exec", methods=["POST"])
def exec_code():
    code = request.form.get("code")
    # VULN: exec with user input
    exec(code)
    return "Executed"

# ============================================================
# DEAD CODE & COMPLEXITY ISSUES
# ============================================================
import re  # Unused import

_unused_helper_var = "this is never used"

def _unused_private_function():
    """This function is never called"""
    return "dead code"

def _another_unused_helper():
    """Also never called"""
    pass

def overly_complex_handler(data, mode, flag, extra=None):
    """This function has high cyclomatic complexity"""
    result = None
    if data:
        if mode == "a":
            if flag:
                if extra:
                    result = data + extra
                else:
                    result = data
            elif mode == "b":
                if flag and extra:
                    result = data + extra + str(flag)
                elif flag or extra:
                    result = data
                else:
                    result = ""
            else:
                if extra:
                    for item in data:
                        if item > 0:
                            if item < 100:
                                result = item
                            elif item < 1000:
                                result = item * 2
                            else:
                                result = item * 3
                        else:
                            result = 0
                else:
                    result = data
        elif mode == "c":
            for i in range(len(data)):
                if data[i] > 0 and data[i] < 50:
                    result = data[i]
                elif data[i] >= 50 and data[i] < 100:
                    result = data[i] * 2
                elif data[i] >= 100:
                    result = data[i] * 3
                else:
                    result = None
    return result

def unreachable_example():
    return "done"
    print("This line is never reached")  # VULN: Unreachable code
    cleanup()

# ============================================================
# DUPLICATE CODE (copy-paste)
# ============================================================
def process_user_data_v1(user_data):
    """First copy of duplicated logic"""
    validated = {}
    if user_data.get("name"):
        validated["name"] = user_data["name"].strip()
    if user_data.get("email"):
        validated["email"] = user_data["email"].strip().lower()
    if user_data.get("age"):
        validated["age"] = int(user_data["age"])
    if user_data.get("phone"):
        validated["phone"] = user_data["phone"].strip()
    if user_data.get("address"):
        validated["address"] = user_data["address"].strip()
    return validated

def process_user_data_v2(user_data):
    """Second copy of duplicated logic (copy-paste)"""
    validated = {}
    if user_data.get("name"):
        validated["name"] = user_data["name"].strip()
    if user_data.get("email"):
        validated["email"] = user_data["email"].strip().lower()
    if user_data.get("age"):
        validated["age"] = int(user_data["age"])
    if user_data.get("phone"):
        validated["phone"] = user_data["phone"].strip()
    if user_data.get("address"):
        validated["address"] = user_data["address"].strip()
    return validated


# ============================================================
# OPEN REDIRECT
# ============================================================
@app.route("/redirect")
def open_redirect():
    url = request.args.get("url", "/")
    # VULN: Open redirect
    return redirect(url)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
