from urllib.request import urlopen


def fetch(request):
    target = request.args.get("url")
    return urlopen(target).read()
