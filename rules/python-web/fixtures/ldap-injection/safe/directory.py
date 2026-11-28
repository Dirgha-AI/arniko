import ldap3
from ldap3.utils.conv import escape_filter_chars
from flask import request


def find_person(connection):
    uid = escape_filter_chars(request.args.get("uid"))
    search_filter = f"(&(objectclass=person)(uid={uid}))"
    connection.search("ou=users,ou=system", search_filter, attributes=ldap3.ALL_ATTRIBUTES)
    return connection.entries
