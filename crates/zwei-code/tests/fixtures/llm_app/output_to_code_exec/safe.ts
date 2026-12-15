import { execFile } from "node:child_process";
import { generateText } from "ai";

execFile("ls", ["-l"]);
