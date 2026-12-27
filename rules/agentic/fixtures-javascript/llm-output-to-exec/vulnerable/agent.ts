import { execSync } from "node:child_process";
import OpenAI from "openai";

const client = new OpenAI();

export async function runSuggestion(prompt: string): Promise<string> {
  const response = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }],
  });
  const command = response.choices[0].message.content as string;
  return execSync(command, { encoding: "utf8" });
}
