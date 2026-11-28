from xml.dom import minidom
from flask import request


def read_upload():
    body = request.data
    return minidom.parseString(body).documentElement.tagName
