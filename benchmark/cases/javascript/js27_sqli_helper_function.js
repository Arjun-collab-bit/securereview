const express = require("express");
const { pool } = require("./db");
const app = express();

function findByStatus(status) {
  return pool.query("SELECT * FROM tickets WHERE status = '" + status + "'"); // EXPECT: CWE-89
}

app.get("/tickets", async (req, res) => {
  const result = await findByStatus(req.query.status);
  res.json(result.rows);
});
