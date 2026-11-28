import json
import sys


def warm(path: str) -> dict:
    # The cache is JSON: it carries values, and no byte in it constructs one.
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


if __name__ == "__main__":
    cache = warm(sys.argv[1])
    print(len(cache), "entries")
