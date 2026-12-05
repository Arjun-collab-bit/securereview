const mysql = require("mysql2");

const pool = mysql.createPool({ host: "db", user: "tickets", database: "tickets" });

function findTicketsByAuthor(author) {
  const sql = `SELECT id, title, state FROM tickets WHERE author = '${author}' ORDER BY created DESC`;
  return pool.promise().query(sql);
}

function getTicket(id) {
  return pool.promise().query("SELECT * FROM tickets WHERE id = ?", [id]);
}

function countByState(state) {
  return pool.promise().query("SELECT COUNT(*) AS n FROM tickets WHERE state = " + mysql.escape(state));
}

module.exports = { findTicketsByAuthor, getTicket, countByState };
