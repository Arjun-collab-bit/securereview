const express = require("express");
const https = require("https");
const axios = require("axios");

const router = express.Router();
const agent = new https.Agent({ rejectUnauthorized: false });

router.post("/test", async (req, res) => {
  const target = req.body.callbackUrl;
  const response = await axios.post(target, { event: "ping" }, { httpsAgent: agent });
  res.json({ status: response.status });
});

router.get("/return", (req, res) => {
  res.redirect(req.query.to);
});

router.get("/return-safe", (req, res) => {
  const allowed = ["/tickets", "/dashboard"];
  res.redirect(allowed.includes(req.query.to) ? req.query.to : "/");
});

module.exports = router;
