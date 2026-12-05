const express = require("express");
const mysql = require("mysql");
const connection = mysql.createConnection({ host: "db", user: "shop" });
const router = express.Router();

router.get("/products", (req, res) => {
  const category = req.query.category;
  const sql = "SELECT name, price FROM products WHERE category = '" + category + "'";
  connection.query(sql, (err, rows) => res.json(rows)); // EXPECT: CWE-89
});

module.exports = router;
