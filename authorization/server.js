require("dotenv").config();
const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const db = require("./db");

const app = express();
app.use(express.json());

app.post("/register", async (req, res) => {
  const { username, password, role, department } = req.body;

  const hashedPassword = await bcrypt.hash(password, 10);

  const sql = `
    INSERT INTO users (   )
    VALUES (?, ?, ?, ?)
  `;

  db.query(sql, [username, hashedPassword, role, department], (err) => {
    if (err) return res.status(400).json({ message: "Username already exists" });
    res.json({ message: "User registered successfully ✅" });
  });
});

app.post("/login", (req, res) => {
  const { username, password } = req.body;

  db.query(
    "SELECT * FROM users WHERE username = ?",
    [username],
    async (err, results) => {
      if (results.length === 0)
        return res.status(401).json({ message: "Invalid credentials" });

      const user = results[0];

      const match = await bcrypt.compare(password, user.password);
      if (!match)
        return res.status(401).json({ message: "Invalid credentials" });

      const token = jwt.sign(
        {
          id: user.id,
          role: user.role,
          department: user.department
        },
        process.env.JWT_SECRET,
        { expiresIn: "1h" }
      );

      res.json({ token });
    }
  );
});

function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ message: "No token" });

  const token = header.split(" ")[1];

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: "Invalid token" });
    req.user = user;
    next();
  });
}

function allowRoles(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role))
      return res.status(403).json({ message: "Access denied" });
    next();
  };
}

app.get("/admin", auth, allowRoles("admin"), (req, res) => {
  res.json({ message: "Welcome admin 👑" });
});

app.get("/finance", auth, (req, res) => {
  if (req.user.department !== "Finance")
    return res.status(403).json({ message: "Finance only" });

  res.json({ message: "Finance data accessed 💼" });
});

app.get("/user/:id", auth, (req, res) => {
  if (req.user.id != req.params.id && req.user.role !== "admin") {
    return res.status(403).json({ message: "Not your data" });
  }

  res.json({ message: "Access granted 🧾" });
});

app.listen(3000, () => {
  console.log("Server running on port 3000 🚀");
});