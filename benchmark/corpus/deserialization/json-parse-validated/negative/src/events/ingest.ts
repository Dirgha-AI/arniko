import express from 'express';

const app = express();

interface Event {
  name: string;
  at: number;
  data?: Record<string, string>;
}

function validate(input: unknown): Event {
  if (typeof input !== 'object' || input === null) throw new Error('event must be an object');
  const record = input as Record<string, unknown>;
  if (typeof record['name'] !== 'string') throw new Error('event name must be a string');
  if (typeof record['at'] !== 'number') throw new Error('event time must be a number');
  const data = record['data'];
  if (data !== undefined && (typeof data !== 'object' || data === null)) throw new Error('event data must be an object');
  return { name: record['name'], at: record['at'], data: data as Record<string, string> | undefined };
}

app.post('/events', (req, res) => {
  const body = req.body.payload;
  const event = validate(JSON.parse(String(body)));
  res.send({ accepted: `${event.name}@${event.at}` });
});

export default app;
