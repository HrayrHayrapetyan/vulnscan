/**
 * VULNERABLE EXPRESS APPLICATION
 * 
 * This file contains intentional security vulnerabilities for demonstration purposes.
 * DO NOT use this code in production!
 * 
 * Each vulnerability is marked with a comment explaining the issue.
 */

const express = require('express');
const mysql = require('mysql');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const axios = require('axios');
const _ = require('lodash');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// =============================================================================
// VULNERABILITY 1: Hardcoded Secrets
// Issue: Credentials should be in environment variables, not source code
// =============================================================================

const JWT_SECRET = 'super_secret_jwt_key_12345';  // VULNERABLE: Hardcoded secret
const API_KEY = 'sk_live_abc123xyz789def456';     // VULNERABLE: Hardcoded API key

const dbConfig = {
    host: 'localhost',
    user: 'root',
    password: 'admin123!@#',  // VULNERABLE: Hardcoded database password
    database: 'myapp'
};

// MongoDB connection string with credentials
const mongoUri = 'mongodb://admin:password123@localhost:27017/myapp';  // VULNERABLE

// =============================================================================
// VULNERABILITY 2: SQL Injection
// Issue: User input directly concatenated into SQL query
// =============================================================================

const db = mysql.createConnection(dbConfig);

app.get('/users', (req, res) => {
    const userId = req.query.id;
    
    // VULNERABLE: SQL Injection - user input directly in query
    const query = "SELECT * FROM users WHERE id = " + userId;
    
    db.query(query, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    
    // VULNERABLE: SQL Injection via string concatenation
    const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
    
    db.query(query, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length > 0) {
            const token = jwt.sign({ user: username }, JWT_SECRET);
            res.json({ token });
        } else {
            res.status(401).json({ error: 'Invalid credentials' });
        }
    });
});

// =============================================================================
// VULNERABILITY 3: NoSQL Injection (MongoDB)
// Issue: User input passed directly to MongoDB query
// =============================================================================

app.get('/products', async (req, res) => {
    // VULNERABLE: NoSQL injection - user controls query object
    const query = req.query;
    
    try {
        const products = await mongoose.model('Product').find(query);
        res.json(products);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// VULNERABLE: Using $where operator with user input
app.get('/search', async (req, res) => {
    const searchTerm = req.query.term;
    
    const results = await mongoose.model('Product').find({
        $where: `this.name.includes('${searchTerm}')`  // VULNERABLE: Code injection
    });
    
    res.json(results);
});

// =============================================================================
// VULNERABILITY 4: Command Injection
// Issue: User input passed to shell command execution
// =============================================================================

app.get('/ping', (req, res) => {
    const host = req.query.host;
    
    // VULNERABLE: Command injection - user input in shell command
    exec(`ping -c 4 ${host}`, (error, stdout, stderr) => {
        if (error) {
            return res.status(500).json({ error: error.message });
        }
        res.json({ output: stdout });
    });
});

app.post('/convert', (req, res) => {
    const filename = req.body.filename;
    
    // VULNERABLE: Command injection via filename
    exec(`convert ${filename} output.png`, (error, stdout) => {
        res.json({ result: stdout });
    });
});

// =============================================================================
// VULNERABILITY 5: Path Traversal
// Issue: User controls file path without validation
// =============================================================================

app.get('/files', (req, res) => {
    const filename = req.query.name;
    
    // VULNERABLE: Path traversal - user can access any file
    const filepath = path.join(__dirname, 'uploads', filename);
    
    fs.readFile(filepath, 'utf8', (err, data) => {
        if (err) return res.status(404).json({ error: 'File not found' });
        res.send(data);
    });
});

app.get('/download', (req, res) => {
    const file = req.query.file;
    
    // VULNERABLE: Path traversal via sendFile
    res.sendFile(file);
});

// =============================================================================
// VULNERABILITY 6: Server-Side Request Forgery (SSRF)
// Issue: User controls URL for server-side request
// =============================================================================

app.get('/fetch', async (req, res) => {
    const url = req.query.url;
    
    // VULNERABLE: SSRF - user controls the URL
    try {
        const response = await axios.get(url);
        res.json(response.data);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/webhook', async (req, res) => {
    const webhookUrl = req.body.callback_url;
    
    // VULNERABLE: SSRF via webhook URL
    await fetch(webhookUrl, {
        method: 'POST',
        body: JSON.stringify({ status: 'complete' })
    });
    
    res.json({ success: true });
});

// =============================================================================
// VULNERABILITY 7: Cross-Site Scripting (XSS)
// Issue: User input reflected without sanitization
// =============================================================================

app.get('/greet', (req, res) => {
    const name = req.query.name;
    
    // VULNERABLE: Reflected XSS - user input in HTML response
    res.send(`<h1>Hello, ${name}!</h1>`);
});

app.get('/search-results', (req, res) => {
    const query = req.query.q;
    
    // VULNERABLE: XSS via innerHTML-like behavior
    res.send(`
        <html>
            <body>
                <h1>Search Results for: ${query}</h1>
                <div id="results"></div>
            </body>
        </html>
    `);
});

// =============================================================================
// VULNERABILITY 8: Prototype Pollution
// Issue: Merging user input into objects unsafely
// =============================================================================

app.post('/settings', (req, res) => {
    const userSettings = req.body;
    
    // VULNERABLE: Prototype pollution via Object.assign
    const settings = Object.assign({}, userSettings);
    
    res.json(settings);
});

app.post('/config', (req, res) => {
    const defaults = { theme: 'light', lang: 'en' };
    
    // VULNERABLE: Prototype pollution via lodash merge
    const config = _.merge(defaults, req.body);
    
    res.json(config);
});

// =============================================================================
// VULNERABILITY 9: Open Redirect
// Issue: User controls redirect destination
// =============================================================================

app.get('/redirect', (req, res) => {
    const url = req.query.url;
    
    // VULNERABLE: Open redirect - attacker can redirect to malicious site
    res.redirect(url);
});

app.get('/goto', (req, res) => {
    const next = req.query.next || '/';
    
    // VULNERABLE: Open redirect via Location header
    res.redirect(302, next);
});

// =============================================================================
// VULNERABILITY 10: Insecure JWT
// Issue: JWT decoded without verification / weak algorithm
// =============================================================================

app.get('/profile', (req, res) => {
    const token = req.headers.authorization?.split(' ')[1];
    
    // VULNERABLE: JWT decoded without verification
    const decoded = jwt.decode(token);
    
    res.json({ user: decoded });
});

// =============================================================================
// VULNERABILITY 11: Insecure Cookies
// Issue: Cookies missing security flags
// =============================================================================

app.post('/session', (req, res) => {
    const sessionId = generateSessionId();
    
    // VULNERABLE: Cookie without secure flags
    res.cookie('session', sessionId, {
        httpOnly: false,  // VULNERABLE: JavaScript can access
        secure: false     // VULNERABLE: Sent over HTTP
    });
    
    res.json({ success: true });
});

// =============================================================================
// VULNERABILITY 12: Code Injection via eval
// Issue: User input passed to eval()
// =============================================================================

app.post('/calculate', (req, res) => {
    const expression = req.body.expression;
    
    // VULNERABLE: Code injection via eval
    try {
        const result = eval(expression);
        res.json({ result });
    } catch (err) {
        res.status(400).json({ error: 'Invalid expression' });
    }
});

app.get('/template', (req, res) => {
    const code = req.query.code;
    
    // VULNERABLE: Code injection via Function constructor
    const fn = new Function('data', code);
    res.json({ result: fn({}) });
});

// =============================================================================
// VULNERABILITY 13: Weak Cryptography
// Issue: Using weak hash algorithms
// =============================================================================

const crypto = require('crypto');

app.post('/hash', (req, res) => {
    const data = req.body.data;
    
    // VULNERABLE: MD5 is cryptographically broken
    const hash = crypto.createHash('md5').update(data).digest('hex');
    
    res.json({ hash });
});

app.get('/token', (req, res) => {
    // VULNERABLE: Math.random is not cryptographically secure
    const token = Math.random().toString(36).substring(2);
    
    res.json({ token });
});

// =============================================================================
// VULNERABILITY 14: Missing Security Headers
// Issue: Express app without helmet
// =============================================================================

// Note: No helmet middleware installed
// app.use(helmet());  // This should be enabled!

// =============================================================================
// VULNERABILITY 15: CORS Misconfiguration
// Issue: CORS allows all origins
// =============================================================================

app.use((req, res, next) => {
    // VULNERABLE: CORS allows all origins
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Methods', '*');
    res.header('Access-Control-Allow-Headers', '*');
    next();
});

// =============================================================================
// VULNERABILITY 16: SSL Disabled
// Issue: TLS certificate verification disabled
// =============================================================================

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';  // VULNERABLE: Disables SSL verification

// =============================================================================
// Helper functions
// =============================================================================

function generateSessionId() {
    return Math.random().toString(36).substring(2);  // VULNERABLE: Weak randomness
}

// =============================================================================
// Start server
// =============================================================================

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
    console.log('WARNING: This is a vulnerable demo app!');
});

module.exports = app;

