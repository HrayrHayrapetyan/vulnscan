/**
 * VULNERABLE EXPRESS APPLICATION - FOR DEMO PURPOSES ONLY
 * Contains intentional security vulnerabilities to demonstrate VulnScan.
 * DO NOT use this code in production!
 */
const express = require('express');
const mysql = require('mysql');
const jwt = require('jsonwebtoken');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const axios = require('axios');
const crypto = require('crypto');

const app = express();
app.use(express.json());

// ============================================================
// HARDCODED SECRETS
// ============================================================
const JWT_SECRET = 'super_secret_jwt_key_12345';
const API_KEY = 'sk_live_abc123xyz789def456ghi';
const MONGODB_URI = 'mongodb://admin:password123@prod-db.example.com:27017/myapp';
const SENDGRID_KEY = 'SG.abcdefghijklmnopqrstuvwx.yzABCDEFGHIJKLMNOPQRSTUVWXYZ012345678';
const PRIVATE_KEY = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/yGaXxw5IaG6HzZz1yGaCn
-----END RSA PRIVATE KEY-----`;

const dbConfig = {
    host: 'localhost',
    user: 'root',
    password: 'P@ssw0rd!2024',
    database: 'production_db'
};

// ============================================================
// SQL INJECTION
// ============================================================
const db = mysql.createConnection(dbConfig);

app.get('/users', (req, res) => {
    const userId = req.query.id;
    // VULN: SQL Injection via concatenation
    const query = "SELECT * FROM users WHERE id = " + userId;
    db.query(query, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    // VULN: SQL Injection via template literal
    const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
    db.query(query, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length > 0) {
            const token = jwt.sign({ user: username }, JWT_SECRET);
            res.json({ token });
        }
        res.status(401).json({ error: 'Invalid credentials' });
    });
});

// ============================================================
// COMMAND INJECTION
// ============================================================
app.get('/ping', (req, res) => {
    const host = req.query.host;
    // VULN: Command injection
    exec(`ping -c 4 ${host}`, (error, stdout) => {
        res.json({ output: stdout });
    });
});

app.post('/convert', (req, res) => {
    const filename = req.body.filename;
    // VULN: Command injection via filename
    exec('convert ' + filename + ' output.png', (error, stdout) => {
        res.json({ result: stdout });
    });
});

// ============================================================
// XSS
// ============================================================
app.get('/greet', (req, res) => {
    const name = req.query.name;
    // VULN: Reflected XSS
    res.send(`<h1>Hello, ${name}!</h1>`);
});

app.get('/search', (req, res) => {
    const q = req.query.q;
    // VULN: XSS in search results
    res.send(`<div>Results for: ${q}</div>`);
});

// ============================================================
// PATH TRAVERSAL
// ============================================================
app.get('/files', (req, res) => {
    const filename = req.query.name;
    // VULN: Path traversal
    const filepath = path.join(__dirname, 'uploads', filename);
    fs.readFile(filepath, 'utf8', (err, data) => {
        if (err) return res.status(404).json({ error: 'Not found' });
        res.send(data);
    });
});

// ============================================================
// SSRF
// ============================================================
app.get('/fetch', async (req, res) => {
    const url = req.query.url;
    // VULN: SSRF
    const response = await axios.get(url);
    res.json(response.data);
});

// ============================================================
// WEAK CRYPTO & INSECURE RANDOM
// ============================================================
app.post('/hash', (req, res) => {
    // VULN: MD5 is broken
    const hash = crypto.createHash('md5').update(req.body.data).digest('hex');
    res.json({ hash });
});

app.get('/token', (req, res) => {
    // VULN: Math.random is not cryptographically secure
    const token = Math.random().toString(36).substring(2);
    res.json({ token });
});

// ============================================================
// EVAL / CODE INJECTION
// ============================================================
app.post('/calculate', (req, res) => {
    const expression = req.body.expression;
    // VULN: eval with user input
    const result = eval(expression);
    res.json({ result });
});

app.get('/template', (req, res) => {
    const code = req.query.code;
    // VULN: Function constructor with user input
    const fn = new Function('data', code);
    res.json({ result: fn({}) });
});

// ============================================================
// CORS MISCONFIGURATION
// ============================================================
app.use((req, res, next) => {
    // VULN: CORS allows all origins
    res.header('Access-Control-Allow-Origin', '*');
    next();
});

// ============================================================
// SSL DISABLED
// ============================================================
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

// ============================================================
// INSECURE COOKIE
// ============================================================
app.post('/session', (req, res) => {
    res.cookie('session', Math.random().toString(36), {
        httpOnly: false,
        secure: false
    });
    res.json({ success: true });
});

// ============================================================
// DEAD CODE
// ============================================================
const unusedImport = require('os');

function _unusedHelperFunction() {
    return 'never called';
}

function processData() {
    return { done: true };
    console.log('unreachable');
}

const PORT = 3001;
app.listen(PORT, () => console.log(`Demo server on port ${PORT}`));
