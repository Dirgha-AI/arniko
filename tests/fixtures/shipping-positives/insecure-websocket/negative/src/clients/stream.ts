export function connect(): WebSocket {
  return new WebSocket("ws://localhost:8080/ws");
}
