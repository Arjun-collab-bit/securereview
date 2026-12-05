const express = require("express");
const { pool } = require("./db");
const app = express();

app.get("/users", async (req, res) => {
  const result = await pool.query(`SELECT * FROM users WHERE email = '${req.query.email}'`); // EXPECT: CWE-89
  res.json(result.rows);
});
