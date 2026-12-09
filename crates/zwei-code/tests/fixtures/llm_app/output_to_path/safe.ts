import { generateText } from "ai";
import fs from "node:fs";
import path from "node:path";

fs.writeFileSync(path.join(UPLOAD_DIR, safeName), text);
