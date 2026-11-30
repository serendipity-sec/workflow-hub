-- 버전 등록 시 자동 보안 검사(#62): 검사 한도(SCAN_MAX_FILE_BYTES)를 넘는 파일은 작업을 만들지 않고
-- execution_status = 'skipped' 실행으로만 기록한다. 건너뛴 실행은 analysis_jobs/attempts 행을 갖지 않으므로
-- 작업·시도 상태 CHECK는 바꾸지 않는다.

ALTER TABLE workflow_hub.scan_runs
    DROP CONSTRAINT scan_runs_execution_status_valid,
    ADD CONSTRAINT scan_runs_execution_status_valid
        CHECK (execution_status IN ('queued', 'running', 'completed', 'failed', 'timed_out', 'cancelled', 'skipped'));

ALTER TABLE workflow_hub.scan_runs
    ADD COLUMN skip_reason text;

ALTER TABLE workflow_hub.scan_runs
    ADD CONSTRAINT scan_runs_skip_reason_valid
        CHECK (skip_reason IN ('file_too_large')),
    ADD CONSTRAINT scan_runs_skip_reason_matches_status
        CHECK ((execution_status = 'skipped') = (skip_reason IS NOT NULL));
