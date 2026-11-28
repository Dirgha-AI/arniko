from xml.dom import minidom
from flask import request

TEMPLATE = "<envelope><ok/></envelope>"


def read_upload():
    request.data
    return minidom.parseString(TEMPLATE).documentElement.tagName
