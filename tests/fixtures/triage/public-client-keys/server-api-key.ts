const GEMINI_API_KEY = 'AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q';
export async function callModel(prompt: string) {
  return fetch(`https://generativelanguage.googleapis.com/v1beta/models:generateContent?key=${GEMINI_API_KEY}`, {
    method: 'POST',
    body: prompt,
  });
}
