const jwt = require("jsonwebtoken");

function authenticate(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  req.user = jwt.verify(token, process.env.JWT_KEY, { algorithms: ["HS256", "none"] }); // EXPECT: CWE-347
  next();
}

module.exports = authenticate;
