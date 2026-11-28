import lxml.etree
from flask import request


def lookup(root):
    staff_id = request.args.get("emplid")
    query = "/Employees/Employee[@emplid='fixed']"
    run_query = lxml.etree.XPath(query)
    return [node for node in run_query(root) if node.get("emplid") == staff_id]
