import websockets


async def connect():
    return await websockets.connect("wss://example.com/ws")
