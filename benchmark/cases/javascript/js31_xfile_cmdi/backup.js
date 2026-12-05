const { execSync } = require("child_process");

function createArchive(name) {
  execSync("tar czf /backups/" + name + ".tgz /srv/data"); // EXPECT: CWE-78
}

module.exports = { createArchive };
