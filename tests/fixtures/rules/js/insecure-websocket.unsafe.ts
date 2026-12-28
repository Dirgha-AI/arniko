export function connect(host: string): WebSocket {
  return new WebSocket("ws://example.com/socket");
}

export function connectHost(host: string): WebSocket {
  return new WebSocket(`ws://${host}/ws`);
}
