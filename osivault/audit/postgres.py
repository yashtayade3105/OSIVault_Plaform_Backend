"""
PostgreSQL immutability trigger installation helper for consuming applications.
Automatically enforces row-level append-only immutability on Neon / PostgreSQL audit tables.
"""

import logging
import re
from django.db import connection

logger = logging.getLogger("osivault.audit.postgres")

_VALID_IDENTIFIER = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,62}$")

AUDIT_TRIGGER_TABLES = (
    "edi_document_audit_log",
    "edi_member_audit_log",
    "saas_company_central_audit_log",
    "osivault_webauthn_auditlog",
)


def install_postgres_immutability_trigger(table_name: str) -> None:
    """
    Installs a PostgreSQL BEFORE UPDATE OR DELETE trigger raising an exception.
    Permits no carve-outs. Only executes when running on PostgreSQL.
    """
    if not _VALID_IDENTIFIER.match(table_name):
        raise ValueError(f"Invalid SQL table identifier: {table_name!r}")

    if connection.vendor != "postgresql":
        return

    trigger_function = f"osivault_prevent_immutability_{table_name}"[:63]
    trigger_name = f"trg_osivault_immutable_{table_name}"[:63]

    fn_sql = f"""
    CREATE OR REPLACE FUNCTION "{trigger_function}"()
    RETURNS TRIGGER AS $$
    BEGIN
        RAISE EXCEPTION 'OSIVault audit entries are immutable and cannot be updated or deleted from table %', TG_TABLE_NAME;
    END;
    $$ LANGUAGE plpgsql;
    """
    drop_sql = f'DROP TRIGGER IF EXISTS "{trigger_name}" ON "{table_name}";'
    trg_sql = f"""
    CREATE TRIGGER "{trigger_name}"
    BEFORE UPDATE OR DELETE ON "{table_name}"
    FOR EACH ROW EXECUTE FUNCTION "{trigger_function}"();
    """

    with connection.cursor() as cursor:
        cursor.execute(fn_sql)
        cursor.execute(drop_sql)
        cursor.execute(trg_sql)


def install_all_audit_triggers(using_connection=None) -> int:
    """
    Idempotently installs PostgreSQL immutability triggers across all registered OSIVault audit tables.
    """
    conn = using_connection or connection
    if getattr(conn, "vendor", "") != "postgresql":
        return 0

    existing_tables = set(conn.introspection.table_names())
    installed = 0
    for table_name in AUDIT_TRIGGER_TABLES:
        if table_name in existing_tables:
            install_postgres_immutability_trigger(table_name)
            installed += 1
    logger.info("Installed PostgreSQL immutability triggers on %d audit table(s).", installed)
    return installed
