const express = require("express");
const { pool } = require("./db");
const app = express();

app.get("/orders", async (req, res) => {
  const limit = parseInt(req.query.limit, 10) || 20;
  const result = await pool.query("SELECT * FROM orders ORDER BY created DESC LIMIT " + limit);
  res.json(result.rows);
});
