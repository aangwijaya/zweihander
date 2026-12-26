const { execAsync } = require("child_process");

await execAsync(`cat ${file}`);
