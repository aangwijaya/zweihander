const { execFile } = require("child_process");

execFile("ls", ["-la", dir], callback);
