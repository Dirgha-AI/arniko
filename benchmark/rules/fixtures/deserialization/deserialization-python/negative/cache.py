import pickle


def load_cache(path: str):
    with open(path, "rb") as handle:
        return pickle.loads(handle.read())
