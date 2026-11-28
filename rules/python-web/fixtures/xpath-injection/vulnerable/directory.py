import lxml.etree
from flask import request


def lookup(root):
    staff_id = request.args.get("emplid")
    query = f"/Employees/Employee[@emplid='{staff_id}']"
    run_query = lxml.etree.XPath(query)
    return run_query(root)
