import { generateText } from "ai";

await generateText({
  model,
  instructions: "You are a helpful assistant.",
  messages: [{ role: "user", content: `<input>${req.body.q}</input>` }],
});
