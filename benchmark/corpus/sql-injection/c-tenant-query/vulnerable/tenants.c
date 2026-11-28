#include <sqlite3.h>
#include <stdio.h>

/* Lists the invoices of the tenant named on the command line. */
int main(int argc, char **argv) {
    sqlite3 *db;
    char statement[512];
    if (argc < 2) {
        return 2;
    }
    sqlite3_open("billing.db", &db);
    snprintf(statement, sizeof statement, "SELECT id FROM invoices WHERE tenant = '%s'", argv[1]);
    return sqlite3_exec(db, statement, NULL, NULL, NULL);
}
