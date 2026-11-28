import marshal
import sys


def warm(path: str) -> dict:
    with open(path, "rb") as handle:
        return marshal.loads(handle.read())


if __name__ == "__main__":
    cache = warm(sys.argv[1])
    print(len(cache), "entries")
