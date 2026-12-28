from urllib.parse import quote
from urllib.request import urlopen


def fetch(request):
    return urlopen("https://example.com/data").read()


def fetch_quoted(request):
    target = quote(request.args.get("url", ""))
    return urlopen(target).read()
