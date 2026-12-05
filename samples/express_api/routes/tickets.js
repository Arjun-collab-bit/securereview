const express = require("express");
const path = require("path");
const { exec } = require("child_process");
const db = require("../lib/db");
const { merge } = require("../lib/util");

const router = express.Router();
const ATTACHMENTS = "/srv/tickets/attachments";
const settings = { pageSize: 20 };

router.get("/", async (req, res) => {
  const [rows] = await db.findTicketsByAuthor(req.query.author);
  res.json(rows);
});

router.get("/:id", async (req, res) => {
  const [rows] = await db.getTicket(parseInt(req.params.id, 10));
  res.json(rows[0] || null);
});

router.get("/:id/attachments/:name", (req, res) => {
  res.sendFile(path.join(ATTACHMENTS, req.params.name));
});

router.get("/:id/attachments-safe/:name", (req, res) => {
  res.sendFile(path.join(ATTACHMENTS, path.basename(req.params.name)));
});

router.post("/:id/archive", (req, res) => {
  const label = req.body.label;
  exec("tar czf /backups/" + label + ".tgz " + ATTACHMENTS, (err) => {
    res.json({ ok: !err });
  });
});

router.patch("/settings", (req, res) => {
  merge(settings, req.body);
  res.json(settings);
});

router.get("/:id/preview", (req, res) => {
  res.send("<h2>Preview for ticket " + req.query.title + "</h2>");
});

module.exports = router;
