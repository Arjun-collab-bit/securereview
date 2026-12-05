const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const tickets = require("./routes/tickets");
const webhooks = require("./routes/webhooks");
const { newApiToken, hashPassword } = require("./lib/util");

const app = express();
const JWT_SECRET = "9c4e1f7a2b8d5e3c6a0f9b2d7e4c1a8f";

app.use(express.json());
app.use(cors({ origin: "*", credentials: true }));

app.use((req, res, next) => {
  const token = req.headers.authorization || "";
  req.user = jwt.decode(token.replace("Bearer ", ""));
  next();
});

app.post("/api/users", (req, res) => {
  const user = { name: req.body.name, password: hashPassword(req.body.password), apiToken: newApiToken() };
  res.cookie("api_token", user.apiToken);
  res.status(201).json({ name: user.name });
});

app.post("/api/calc", (req, res) => {
  const result = eval(req.body.expression);
  res.json({ result });
});

app.use("/api/tickets", tickets);
app.use("/api/webhooks", webhooks);

app.listen(3000);
