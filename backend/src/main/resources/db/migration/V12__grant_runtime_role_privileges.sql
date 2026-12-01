-- 런타임 DB 계정에 workflow_hub 스키마 USAGE와 테이블 DML(SELECT/INSERT/UPDATE/DELETE)만 부여한다(#68).
-- 이후 마이그레이션이 추가하는 테이블에도 같은 권한이 자동으로 부여되도록 기본 권한을 설정한다.
-- CREATE, TRUNCATE, REFERENCES, TRIGGER는 부여하지 않는다.
DO $flyway_grant$
DECLARE
    runtime_role text := '${runtime.role}';
    history_table text := '${flyway:table}';
BEGIN
    IF btrim(runtime_role) = '' THEN
        RAISE EXCEPTION 'Flyway placeholder runtime.role must not be blank';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = runtime_role) THEN
        RAISE EXCEPTION 'Runtime DB role % does not exist', runtime_role;
    END IF;

    EXECUTE format('GRANT USAGE ON SCHEMA workflow_hub TO %I', runtime_role);
    EXECUTE format(
        'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA workflow_hub TO %I',
        runtime_role
    );
    EXECUTE format(
        'ALTER DEFAULT PRIVILEGES IN SCHEMA workflow_hub GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I',
        runtime_role
    );

    -- 계정이 분리된 경우 런타임 계정이 Flyway 마이그레이션 이력 테이블을 읽거나 수정하지 못하게 제외한다.
    IF runtime_role <> current_user
        AND to_regclass(format('workflow_hub.%I', history_table)) IS NOT NULL THEN
        EXECUTE format(
            'REVOKE ALL ON TABLE workflow_hub.%I FROM %I',
            history_table,
            runtime_role
        );
    END IF;
END
$flyway_grant$;
