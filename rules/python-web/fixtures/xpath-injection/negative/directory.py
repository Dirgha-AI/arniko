import lxml.etree
from flask import request

EMPLOYEES = "/Employees/Employee"


def lookup(root):
    staff_id = request.args.get("emplid")
    nodes = root.xpath(EMPLOYEES)
    return [node for node in nodes if node.get("emplid") == staff_id]
