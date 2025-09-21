const express = require("express");
const router = express.Router();
const { login, logout, changePass }  = require("./models");

router.post("/login", login);
router.post("/logout", logout);
router.post("/change-password", changePass);

module.exports = router;