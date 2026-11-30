-- 두 버전의 보안 검사 assessment를 비교하는 실행(assessment_comparison_runs)과 시도(assessment_comparison_attempts) 저장 구조(#63).
--
-- 비교 실행의 식별은 방향이 있는 (기준 검사 실행, 대상 검사 실행) 쌍이다. 입력은 각 버전의 가장 최근 completed 검사 실행이다.
-- 비교 결과 본문(comparison JSON)은 비공개 S3에 두고, 화면 구성에 필요한 요약·상태·오류만 DB에 둔다.
-- 비교는 워커가 계산하고 백엔드는 출력 계약을 검증해 저장만 한다. 이 표는 그래프 diff인 workflow_comparisons(V5)와 무관하다.
-- 한 작업(실행)이 시도를 여러 번 가질 수 있어 실행 행이 analysis_jobs와 같은 역할(현재 시도·임대·재시도 횟수)을 겸한다.
-- 실행 ID가 곧 워커 작업 ID(taskId)다.

CREATE TABLE workflow_hub.assessment_comparison_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workflow_id uuid NOT NULL REFERENCES workflow_hub.workflows (id),
    base_version_id uuid NOT NULL REFERENCES workflow_hub.workflow_versions (id),
    target_version_id uuid NOT NULL REFERENCES workflow_hub.workflow_versions (id),
    base_scan_run_id uuid NOT NULL REFERENCES workflow_hub.scan_runs (id),
    target_scan_run_id uuid NOT NULL REFERENCES workflow_hub.scan_runs (id),

    execution_status text NOT NULL
        CONSTRAINT assessment_comparison_runs_execution_status_valid
            CHECK (execution_status IN ('queued', 'running', 'completed', 'failed', 'timed_out', 'cancelled')),

    current_attempt_id uuid NOT NULL,
    attempt_number integer NOT NULL
        CONSTRAINT assessment_comparison_runs_attempt_number_positive CHECK (attempt_number >= 1),
    max_attempts integer NOT NULL
        CONSTRAINT assessment_comparison_runs_max_attempts_positive CHECK (max_attempts >= 1),
    lease_expires_at timestamptz,

    -- 화면 기본 구성용 요약 (completed 시에만 기록, S3 조회 없이 응답)
    comparison_version text,
    comparison_status text
        CONSTRAINT assessment_comparison_runs_comparison_status_valid
            CHECK (comparison_status IS NULL OR comparison_status IN ('compared', 'inconclusive')),
    basis text
        CONSTRAINT assessment_comparison_runs_basis_valid
            CHECK (basis IS NULL OR basis IN ('same_input', 'same_assessment_contract', 'incompatible_or_failed')),
    count_before_findings integer
        CONSTRAINT assessment_comparison_runs_count_before_non_negative CHECK (count_before_findings IS NULL OR count_before_findings >= 0),
    count_after_findings integer
        CONSTRAINT assessment_comparison_runs_count_after_non_negative CHECK (count_after_findings IS NULL OR count_after_findings >= 0),
    count_persisting integer
        CONSTRAINT assessment_comparison_runs_count_persisting_non_negative CHECK (count_persisting IS NULL OR count_persisting >= 0),
    count_not_observed integer
        CONSTRAINT assessment_comparison_runs_count_not_observed_non_negative CHECK (count_not_observed IS NULL OR count_not_observed >= 0),
    count_newly_observed integer
        CONSTRAINT assessment_comparison_runs_count_newly_observed_non_negative CHECK (count_newly_observed IS NULL OR count_newly_observed >= 0),
    count_inconclusive integer
        CONSTRAINT assessment_comparison_runs_count_inconclusive_non_negative CHECK (count_inconclusive IS NULL OR count_inconclusive >= 0),
    -- 비교 전체의 사유 코드. 워커가 낸 순서를 그대로 둔다.
    codes text[],
    -- 워커가 낸 원래 status. 두 검사의 엔진·규칙·assessment 버전이 다르면 백엔드가 comparison_status를 inconclusive로 낮추고
    -- 그 사유를 backend_codes에 둔다(워커 codes와 섞지 않는다). S3 원문은 워커 출력 그대로다.
    worker_comparison_status text
        CONSTRAINT assessment_comparison_runs_worker_status_valid
            CHECK (worker_comparison_status IS NULL OR worker_comparison_status IN ('compared', 'inconclusive')),
    backend_codes text[],

    -- 검증을 통과한 comparison JSON을 담은 비공개 S3 객체 키. 브라우저에 노출하지 않으며 버전 purge가 객체를 지우면 NULL이 된다.
    result_s3_key text,

    -- 실패·시간 초과·취소 오류 정보
    error_code text,
    error_message text,
    error_retryable boolean,

    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    finished_at timestamptz,

    CONSTRAINT assessment_comparison_runs_distinct_versions CHECK (base_version_id <> target_version_id),
    CONSTRAINT assessment_comparison_runs_distinct_scans CHECK (base_scan_run_id <> target_scan_run_id),
    CONSTRAINT assessment_comparison_runs_attempt_within_max CHECK (attempt_number <= max_attempts),
    CONSTRAINT assessment_comparison_runs_result_key_requires_completed
        CHECK (result_s3_key IS NULL OR execution_status = 'completed'),
    -- 요약은 completed일 때만, 그리고 completed이면 항상 있다. 결과 객체 키는 purge로 먼저 사라질 수 있어 요약과 묶지 않는다.
    CONSTRAINT assessment_comparison_runs_summary_iff_completed
        CHECK ((execution_status = 'completed') = (comparison_status IS NOT NULL)),
    CONSTRAINT assessment_comparison_runs_summary_complete
        CHECK (
            comparison_status IS NULL
            OR (comparison_version IS NOT NULL
                AND basis IS NOT NULL
                AND count_before_findings IS NOT NULL
                AND count_after_findings IS NOT NULL
                AND count_persisting IS NOT NULL
                AND count_not_observed IS NOT NULL
                AND count_newly_observed IS NOT NULL
                AND count_inconclusive IS NOT NULL
                AND codes IS NOT NULL
                AND worker_comparison_status IS NOT NULL
                AND backend_codes IS NOT NULL)),
    -- 백엔드는 status를 낮추기만 하며, 낮출 때는 사유 코드가 반드시 있다.
    CONSTRAINT assessment_comparison_runs_status_adjustment
        CHECK (
            comparison_status IS NULL
            OR comparison_status = worker_comparison_status
            OR (comparison_status = 'inconclusive' AND cardinality(backend_codes) > 0))
);

-- 같은 방향의 검사 쌍은 진행 중이거나 완료된 실행을 최대 1건만 허용한다. 실패·시간 초과·취소 실행은 새 실행을 막지 않는다.
CREATE UNIQUE INDEX assessment_comparison_runs_one_live_per_pair_idx
    ON workflow_hub.assessment_comparison_runs (base_scan_run_id, target_scan_run_id)
    WHERE execution_status IN ('queued', 'running', 'completed');

-- 워크플로 삭제 시 진행 중 비교를 빠르게 취소하는 데 쓴다.
CREATE INDEX assessment_comparison_runs_workflow_active_idx
    ON workflow_hub.assessment_comparison_runs (workflow_id)
    WHERE execution_status IN ('queued', 'running');

-- 버전 삭제 시 취소와 purge가 해당 버전이 기준·대상인 실행을 찾는 데 쓴다.
CREATE INDEX assessment_comparison_runs_base_version_idx
    ON workflow_hub.assessment_comparison_runs (base_version_id);

CREATE INDEX assessment_comparison_runs_target_version_idx
    ON workflow_hub.assessment_comparison_runs (target_version_id);

-- 임대 만료 회수 스케줄러가 만료된 running 실행을 찾는 데 쓴다.
CREATE INDEX assessment_comparison_runs_expired_lease_idx
    ON workflow_hub.assessment_comparison_runs (lease_expires_at, id)
    WHERE execution_status = 'running' AND lease_expires_at IS NOT NULL;

-- 미전달·DLQ 등으로 오래 queued에 머문 실행을 회수하는 데 쓴다.
CREATE INDEX assessment_comparison_runs_stale_queued_idx
    ON workflow_hub.assessment_comparison_runs (updated_at, id)
    WHERE execution_status = 'queued';

-- 정리 작업(pending_objects)이 결과 객체 참조를 확인할 때 쓴다.
CREATE INDEX assessment_comparison_runs_result_s3_key_idx
    ON workflow_hub.assessment_comparison_runs (result_s3_key)
    WHERE result_s3_key IS NOT NULL;

CREATE TABLE workflow_hub.assessment_comparison_attempts (
    id uuid PRIMARY KEY,
    comparison_run_id uuid NOT NULL REFERENCES workflow_hub.assessment_comparison_runs (id),
    attempt_number integer NOT NULL
        CONSTRAINT assessment_comparison_attempts_number_positive CHECK (attempt_number >= 1),
    status text NOT NULL
        CONSTRAINT assessment_comparison_attempts_status_valid
            CHECK (status IN ('queued', 'running', 'accepted', 'expired', 'cancelled')),
    started_at timestamptz,
    lease_expires_at timestamptz,
    finished_at timestamptz,
    result_idempotency_key text
        CONSTRAINT assessment_comparison_attempts_idempotency_format
            CHECK (result_idempotency_key IS NULL OR result_idempotency_key ~ '^[0-9a-f]{64}$'),
    accepted_execution_status text,
    -- 마지막 SQS 발행 시도 시각과 발행 성공 확인 시각. 미확인 queued 시도는 회수기가 같은 attemptId로 다시 발행한다.
    -- 시도를 만들 때 created_at과 같은 값으로 기록하므로, 더 크면 회수기가 다시 발행을 시도한 것이다.
    dispatch_attempted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    dispatched_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT assessment_comparison_attempts_run_number_unique UNIQUE (comparison_run_id, attempt_number)
);

-- 발행이 확인되지 않은 queued 시도를 재발행할 때 쓴다.
CREATE INDEX assessment_comparison_attempts_undispatched_idx
    ON workflow_hub.assessment_comparison_attempts (dispatch_attempted_at, id)
    WHERE status = 'queued' AND dispatched_at IS NULL;
