import { generateText } from "ai";

await db.query("select * from t where id = $1", [userId]);
