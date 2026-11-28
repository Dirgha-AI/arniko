import ldap3
from flask import request


def find_person(connection):
    uid = request.args.get("uid")
    search_filter = f"(&(objectclass=person)(uid={uid}))"
    connection.search("ou=users,ou=system", search_filter, attributes=ldap3.ALL_ATTRIBUTES)
    return connection.entries
