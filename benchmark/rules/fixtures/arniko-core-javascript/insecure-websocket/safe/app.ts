export function connect(): WebSocket {
  return new WebSocket("wss://example.com/socket");
}
