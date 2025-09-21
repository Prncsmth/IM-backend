const db = require("./db");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const JWT_SECRET = process.env.JWT_SECRET;

const login = async (req, res) => {
  const { email, password } = req.body;

  const [ user ] = await db.query(`SELECT * FROM users WHERE email = ?`, [email]);
  console.log(user);

  if(!user){
    return res.json({ message: "No user found" });
  }

  const payload = { email: user.email };

  const validPass = await bcrypt.compare(password, user.password);
  console.log(validPass);
  if(!validPass) return res.json({ status: false, message: "Invalid Email or Password" });

  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: "1h" });

  res.cookie("token", token, {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    maxAge: 60 * 60 * 1000,
  })

  res.json({ status: true, message: "Login Successful!" });
}

const logout = async (req, res) => {
  res.clearCookie("token", {
    httpOnly: true,
    secure: true,
    sameSite: "strict"
  })

  res.json({ status: true, message: "Logout Successfull" });
}

const changePass = async (req, res) => {
  console.log(req.body);
  const { email, currentPassword, newPassword } = req.body.formData;
  console.log(email,currentPassword,newPassword);

  try {
    const rows = await db.query(`SELECT password FROM users WHERE email = ?`, [email]);

    if (rows.length === 0) {
      return res.json({ status: false, message: "User not found" });
    }

    const oldPassDB = rows[0].password;

    const validPass = await bcrypt.compare(currentPassword, oldPassDB);
    if (!validPass) {
      return res.json({ status: false, message: "Current Password Invalid!" });
    }

    const hashedNewPass = await bcrypt.hash(newPassword, 10);

    await db.query(`UPDATE users SET password = ? WHERE email = ?`, [hashedNewPass, email]);

    res.json({ status: true, message: "Password changed successfully!" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ status: false, message: "Server error" });
  }
};


module.exports = { login, logout, changePass };