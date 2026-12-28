export function connect(): WebSocket {
  return new WebSocket("ws://example.com/socket");
}
