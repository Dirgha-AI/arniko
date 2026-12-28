import websockets


async def connect():
    return await websockets.connect("wss://example.com/ws")


async def connect_local():
    return await websockets.connect("ws://localhost:8080/ws")
