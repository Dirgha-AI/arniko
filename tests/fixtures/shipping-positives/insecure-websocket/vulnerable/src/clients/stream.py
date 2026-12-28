import websockets


async def connect():
    return await websockets.connect("ws://example.com/ws")
