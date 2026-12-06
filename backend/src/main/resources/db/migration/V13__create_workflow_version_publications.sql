ALTER TABLE workflow_hub.workflow_versions
    ADD COLUMN publication_status varchar NOT NULL DEFAULT 'private'
        CHECK (publication_status IN ('private', 'published', 'withdrawn')),
    ADD CONSTRAINT workflow_versions_deleted_not_published
        CHECK (deleted_at IS NULL OR publication_status <> 'published');

CREATE TABLE workflow_hub.workflow_version_publications (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workflow_version_id uuid NOT NULL REFERENCES workflow_hub.workflow_versions (id),
    published_at timestamptz NOT NULL,
    withdrawn_at timestamptz,
    author_display_name text NOT NULL,
    source_url text,
    redistribution_type text NOT NULL
        CHECK (redistribution_type IN ('MIT', 'CC_BY_4_0', 'PERSONAL_USE_ONLY', 'CUSTOM')),
    redistribution_note text,
    policy_version text NOT NULL,
    policy_decision text NOT NULL CHECK (policy_decision IN ('allow', 'review')),
    scan_run_id uuid NOT NULL REFERENCES workflow_hub.scan_runs (id),
    content_sha256 text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    scan_summary jsonb NOT NULL CHECK (jsonb_typeof(scan_summary) = 'object'),
    review_owner_id text NOT NULL,
    review_scope jsonb NOT NULL CHECK (jsonb_typeof(review_scope) = 'object'),
    review_result text NOT NULL CHECK (review_result = 'confirmed'),
    reviewed_at timestamptz NOT NULL,
    CHECK (redistribution_type <> 'CUSTOM' OR COALESCE(redistribution_note ~ '[^[:space:]]', false))
);

CREATE UNIQUE INDEX workflow_version_publications_one_active_idx
    ON workflow_hub.workflow_version_publications (workflow_version_id)
    WHERE withdrawn_at IS NULL;
