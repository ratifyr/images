const fs = require("fs");
const childProcess = require("child_process");

function handle(req) {
  const result = eval(req.query.expr);
  childProcess.exec("ls " + req.query.dir);
  fs.readFileSync(req.query.path);
  const payload = Buffer.from("Y29uc29sZS5sb2coMSk=", "base64").toString();
  eval(payload);
  new Function(atob("cmV0dXJuIDE="))();
  return result;
}

module.exports = { handle };
