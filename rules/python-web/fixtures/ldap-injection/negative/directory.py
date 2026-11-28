import ldap3
from flask import request

PERSON_BY_UID = "(&(objectclass=person)(uid=service-account))"


def find_service(connection):
    wanted = request.args.get("service")
    connection.search("ou=users,ou=system", PERSON_BY_UID, attributes=ldap3.ALL_ATTRIBUTES)
    return [entry for entry in connection.entries if entry.cn.value == wanted]
