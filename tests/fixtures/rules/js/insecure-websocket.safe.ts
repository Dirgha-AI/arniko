export function connect(): WebSocket {
  return new WebSocket("wss://example.com/socket");
}

export function connectLocal(port: number): WebSocket {
  return new WebSocket(`ws://127.0.0.1:${port}/ws`);
}

export function connectNamed(): WebSocket {
  return new WebSocket("ws://localhost:8080/ws");
}
