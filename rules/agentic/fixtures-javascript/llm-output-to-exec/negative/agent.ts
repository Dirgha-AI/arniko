import OpenAI from "openai";

const client = new OpenAI();

export async function suggestPlan(prompt: string): Promise<unknown> {
  const response = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }],
  });
  const text = response.choices[0].message.content ?? "{}";
  return JSON.parse(text);
}

export function runLocal(command: string): string {
  return eval(command);
}
