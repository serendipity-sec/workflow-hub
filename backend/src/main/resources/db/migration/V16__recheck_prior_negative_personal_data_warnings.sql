-- V14의 0건 단축 판별과 불완전한 개인정보 검사 범위를 구분할 판별 이력이 없다.
-- 기존 음성 판별은 다음 최신 조회에서 현재 검사 범위 기준으로 다시 판별할 수 있도록 초기화한다.
UPDATE workflow_hub.scan_runs
SET summary_personal_data_warning = NULL,
    summary_personal_data_warning_checked_at = NULL
WHERE summary_personal_data_warning IS FALSE
  AND summary_personal_data_warning_checked_at IS NOT NULL;
