const express   = require("express");
const cors      = require("cors");
const mysql     = require("mysql2");
const bcrypt    = require("bcryptjs")
const jwt       = require("jsonwebtoken");
const crypto    = require("crypto");
const sendEmail = require("./utils/sendEmail");
const authMiddleware = require("./middleware/authMiddleware");
require("dotenv").config();

const app = express();


app.use(cors());
app.use(express.json());

//mysql database connection
const db = mysql.createConnection({
    host:"localhost",
    user:"root",
    password:"",
    database:"userdb"
});

db.connect(err=>{
    if(err) throw err;
    console.log("Mysql Database Connected");
});

// Register API
app.post("/register", async (req, res) => {
  const { username, email, password } = req.body;
  const hashedPassword = await bcrypt.hash(password, 10);

  const sql = "INSERT INTO users (username, email, password) VALUES (?, ?, ?)";
  db.query(sql, [username, email, hashedPassword], (err, result) => {
    if (err) return res.status(400).json({ error: "User already exists" });    
    res.json({ message: "User registered" });
  });
});


// Login API
app.post("/login", (req, res) => {
  const { email, password } = req.body;

  const sql = "SELECT * FROM users WHERE email=?";
  db.query(sql, [email], async (err, result) => {
    if (result.length === 0)
      return res.status(401).json({ message: "Invalid credentials" });

    const user = result[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match)
      return res.status(401).json({ message: "Invalid credentials" });

    const accessToken = jwt.sign(
      { id: user.id },
      process.env.JWT_SECRET,
      { expiresIn: "15m" }
    );

    const refreshToken = jwt.sign(
      { id: user.id },
      process.env.REFRESH_SECRET,
      { expiresIn: "7d" }
    );

    db.query(
      "UPDATE users SET refresh_token=? WHERE id=?",
      [refreshToken, user.id]
    );

    res.json({ accessToken, refreshToken });
  });
});

app.get("/dashboard", authMiddleware, (req, res) => {
  res.json({ message: "Welcome to dashboard", userId: req.userId });
});

//forgot password
app.post("/forgot-password", (req, res) => {
  const { email } = req.body;
  const token = crypto.randomBytes(32).toString("hex");
  const expiry = Date.now() + 10 * 60 * 1000; // 10 mins

  const sql = "UPDATE users SET reset_token=?, reset_token_expiry=? WHERE email=?";
  db.query(sql, [token, expiry, email], async (err, result) => {
    if (result.affectedRows === 0)
      return res.status(404).json({ message: "Email not found" });

    const resetLink = `${process.env.CLIENT_URL}/reset-password/${token}`;
    await sendEmail(email, resetLink);

    res.json({ message: "Reset link sent to email" });
  });
});

//reset password
app.post("/reset-password/:token", async (req, res) => {
  const { password } = req.body;
  const { token } = req.params;

  const sql = "SELECT * FROM users WHERE reset_token=? AND reset_token_expiry > ?";
  db.query(sql, [token, Date.now()], async (err, result) => {
    if (result.length === 0)
      return res.status(400).json({ message: "Invalid or expired token" });

    const hashedPassword = await bcrypt.hash(password, 10);

    const updateSql =
      "UPDATE users SET password=?, reset_token=NULL, reset_token_expiry=NULL WHERE id=?";
    db.query(updateSql, [hashedPassword, result[0].id]);

    res.json({ message: "Password reset successful" });
  });
});

//refresh token
app.post("/refresh-token", (req, res) => {
  const { refreshToken } = req.body;

  if (!refreshToken)
    return res.status(401).json({ message: "No refresh token" });

  jwt.verify(refreshToken, process.env.REFRESH_SECRET, (err, decoded) => {
    if (err) return res.status(403).json({ message: "Invalid refresh token" });

    const newAccessToken = jwt.sign(
      { id: decoded.id },
      process.env.JWT_SECRET,
      { expiresIn: "15m" }
    );

    res.json({ accessToken: newAccessToken });
  });
});

//logout
app.post("/logout", (req, res) => {
  const { refreshToken } = req.body;

  db.query(
    "UPDATE users SET refresh_token=NULL WHERE refresh_token=?",
    [refreshToken]
  );

  res.json({ message: "Logged out successfully" });
});

app.listen(5000, ()=>console.log("Server is running on prot 5000"));