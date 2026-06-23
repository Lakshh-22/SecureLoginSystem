const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcrypt");
const session = require("express-session");
const bodyParser = require("body-parser");

const app = express();
const PORT = 3000;

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());

app.use(
    session({
        secret: "secureloginsecret",
        resave: false,
        saveUninitialized: false,
        cookie: {
            httpOnly: true,
            maxAge: 600000
        }
    })
);

// Static Files
app.use(express.static("public"));

// Database
const db = new sqlite3.Database("./database/users.db", (err) => {
    if (err) {
        console.log(err.message);
    } else {
        console.log("Database Connected");
    }
});

// Create Table
db.run(`
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT
)
`);

// ---------------- REGISTER ----------------

app.post("/register", async (req, res) => {

    const { username, password } = req.body;

    if (!username || !password) {
        return res.send("Please fill all fields");
    }

    if (username.length < 3) {
        return res.send("Username must be at least 3 characters");
    }

    if (password.length < 6) {
        return res.send("Password must be at least 6 characters");
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    db.run(
        "INSERT INTO users(username,password) VALUES(?,?)",
        [username, hashedPassword],
        function (err) {

            if (err) {
                return res.send("Username already exists");
            }

            res.send(`
                <h2>Registration Successful!</h2>
                <a href="/login.html">Go to Login</a>
            `);

        }
    );

});

// ---------------- LOGIN ----------------

app.post("/login", (req, res) => {

    const { username, password } = req.body;

    if (!username || !password) {
        return res.send("Please enter username and password");
    }

    db.get(
        "SELECT * FROM users WHERE username=?",
        [username],
        async (err, user) => {

            if (err) {
                return res.send("Database Error");
            }

            if (!user) {
                return res.send("Invalid Username");
            }

            const match = await bcrypt.compare(password, user.password);

            if (!match) {
                return res.send("Invalid Password");
            }

            req.session.user = user.username;

            res.redirect("/dashboard");

        }
    );

});

// ---------------- DASHBOARD ----------------

app.get("/dashboard", (req, res) => {

    if (!req.session.user) {
        return res.redirect("/login.html");
    }

    res.send(`
    <!DOCTYPE html>

    <html>

    <head>

    <title>Dashboard</title>

    <style>

    body{

        font-family:Arial;
        background:#f2f2f2;
        text-align:center;
        margin-top:100px;

    }

    .box{

        width:500px;
        margin:auto;
        background:white;
        padding:30px;
        border-radius:10px;
        box-shadow:0px 0px 10px gray;

    }

    button{

        padding:10px 20px;
        background:#0077cc;
        color:white;
        border:none;

    }

    </style>

    </head>

    <body>

    <div class="box">

    <h1>Welcome ${req.session.user}</h1>

    <h3>Secure Login System</h3>

    <p>You have successfully logged in.</p>

    <h4>Implemented Security Features</h4>

    <ul style="text-align:left;display:inline-block;">

    <li>Password Hashing (bcrypt)</li>

    <li>Input Validation</li>

    <li>SQL Injection Protection</li>

    <li>Session Management</li>

    <li>Logout Functionality</li>

    </ul>

    <br><br>

    <a href="/logout">

    <button>Logout</button>

    </a>

    </div>

    </body>

    </html>
    `);

});

// ---------------- LOGOUT ----------------

app.get("/logout", (req, res) => {

    req.session.destroy(() => {

        res.redirect("/login.html");

    });

});

// ---------------- START SERVER ----------------

app.listen(PORT, () => {

    console.log(`Server is running on http://localhost:${PORT}`);

});