import { generateText } from "ai";

const { text: completionText } = await generateText({ model, prompt });
el.innerHTML = completionText;
