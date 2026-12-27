import json

from openai import OpenAI

client = OpenAI()


def suggest_plan(prompt: str) -> dict:
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )
    text = response.choices[0].message.content or "{}"
    return json.loads(text)


def run_local(command: str) -> str:
    return eval(command)
