CREATE TABLE workflow_hub.workflow_version_guides (
    version_id uuid PRIMARY KEY REFERENCES workflow_hub.workflow_versions (id),
    content text NOT NULL,
    model text,
    generated_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    author_edited boolean NOT NULL DEFAULT false,
    generation_used boolean NOT NULL DEFAULT false,
    CHECK ((model IS NULL) = (generated_at IS NULL))
);
