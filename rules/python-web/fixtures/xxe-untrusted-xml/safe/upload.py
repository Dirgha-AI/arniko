from defusedxml.minidom import parseString
from flask import request


def read_upload():
    body = request.data
    return parseString(body).documentElement.tagName
