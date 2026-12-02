-- 개인정보 경고 판별을 시도한 시각. NULL이 아니면 경고가 NULL(판별 불가)이어도 원문을 다시 읽지 않는다.
ALTER TABLE workflow_hub.scan_runs
    ADD COLUMN summary_personal_data_warning_checked_at TIMESTAMPTZ;

UPDATE workflow_hub.scan_runs
SET summary_personal_data_warning_checked_at = COALESCE(finished_at, statement_timestamp())
WHERE summary_personal_data_warning IS NOT NULL;
