-- Isolated Logto 1.45, PostgreSQL >= 14. Run as the provisioning operator.
-- Supply schema_name, tenant, subject, resource and reader via psql variables.
-- No table grants or membership of the Logto tenant role are given to the reader.
\set ON_ERROR_STOP on
BEGIN;
SELECT r.rolname AS tenant_role
FROM public.tenants t JOIN pg_catalog.pg_roles r ON r.rolname=t.db_user
WHERE t.id=:'tenant' AND NOT r.rolsuper AND NOT r.rolbypassrls
      AND NOT pg_catalog.pg_has_role(:'reader', r.oid, 'MEMBER') \gset

CREATE SCHEMA :"schema_name";
REVOKE ALL ON SCHEMA :"schema_name" FROM PUBLIC;
-- Logto policies check CURRENT_USER. Run this fixed, zero-argument query as
-- the existing constrained tenant role. An ordinary view keeps the caller's
-- CURRENT_USER and silently hides even an active account from the reader.
CREATE FUNCTION :"schema_name".read_account()
RETURNS TABLE(subject text, resource text, suspended boolean, scopes text[])
LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT :'subject'::text, r.indicator,
           u.id IS NULL OR u.is_suspended OR u.is_password_expired,
           ARRAY(
              SELECT DISTINCT s.name::text AS scope
              FROM public.users_roles ur
              JOIN public.roles_scopes rs ON rs.tenant_id=ur.tenant_id AND rs.role_id=ur.role_id
              JOIN public.scopes s ON s.tenant_id=rs.tenant_id AND s.id=rs.scope_id
              WHERE ur.tenant_id=u.tenant_id AND ur.user_id=u.id AND s.resource_id=r.id
              ORDER BY scope
           )
    FROM public.tenants t
    JOIN public.resources r ON r.tenant_id=t.id AND r.indicator=:'resource'
    LEFT JOIN public.users u ON u.tenant_id=t.id AND u.id=:'subject'
    WHERE t.id=:'tenant' AND t.db_user=CURRENT_USER;
END;
REVOKE ALL ON FUNCTION :"schema_name".read_account() FROM PUBLIC;
ALTER FUNCTION :"schema_name".read_account() OWNER TO :"tenant_role";
CREATE VIEW :"schema_name".account WITH (security_barrier=true) AS
SELECT * FROM :"schema_name".read_account();
GRANT USAGE ON SCHEMA :"schema_name" TO :"reader";
GRANT EXECUTE ON FUNCTION :"schema_name".read_account() TO :"reader";
GRANT SELECT ON :"schema_name".account TO :"reader";
COMMIT;
