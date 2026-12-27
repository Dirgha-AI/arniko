from openai import OpenAI

client = OpenAI()


def run_suggestion(prompt: str) -> str:
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )
    return eval(response.choices[0].message.content)
