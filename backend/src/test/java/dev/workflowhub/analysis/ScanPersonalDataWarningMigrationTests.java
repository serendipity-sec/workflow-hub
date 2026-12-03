package dev.workflowhub.analysis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.groups.Tuple.tuple;

import java.util.Map;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;

class ScanPersonalDataWarningMigrationTests {
  @Test
  void reopensPriorNegativesAndKeepsPositiveAndAlreadyCheckedUnknown() {
    try (var postgres = new PostgreSQLContainer("postgres:17-alpine")) {
      postgres.start();
      Flyway.configure()
          .dataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())
          .defaultSchema("workflow_hub")
          .schemas("workflow_hub")
          .placeholders(Map.of("runtime.role", postgres.getUsername()))
          .target("14")
          .load()
          .migrate();
      var jdbc =
          JdbcClient.create(
              new DriverManagerDataSource(
                  postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword()));
      jdbc.sql(
              """
              WITH workflow AS (
                INSERT INTO workflow_hub.workflows (owner_id, title)
                VALUES ('test-owner', 'Migration fixture') RETURNING id
              ), version AS (
                INSERT INTO workflow_hub.workflow_versions (workflow_id, version, s3_object_key)
                SELECT id, 'v1', 'fixture/v1.json' FROM workflow RETURNING id, workflow_id
              )
              INSERT INTO workflow_hub.scan_runs (
                workflow_id, workflow_version_id, input_sha256, size_bytes, execution_status,
                analysis_coverage, summary_headline, summary_personal_data_warning, finished_at
              )
              SELECT workflow_id, id, repeat('a', 64), 1, 'completed',
                     'checked', label, warning, '2026-12-01T00:00:00Z'
              FROM version CROSS JOIN (VALUES
                ('checked-unknown', NULL::boolean),
                ('negative', false),
                ('positive', true),
                ('unchecked', NULL::boolean)
              ) AS fixtures(label, warning)
              """)
          .update();

      var config =
          Flyway.configure()
              .dataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())
              .defaultSchema("workflow_hub")
              .schemas("workflow_hub")
              .placeholders(Map.of("runtime.role", postgres.getUsername()));
      assertThat(config.target("15").load().migrate().migrationsExecuted).isEqualTo(1);
      assertThat(
              jdbc.sql(
                      """
                      SELECT summary_personal_data_warning_checked_at = finished_at
                      FROM workflow_hub.scan_runs WHERE summary_headline = 'negative'
                      """)
                  .query(Boolean.class)
                  .single())
          .isTrue();
      jdbc.sql(
              """
              UPDATE workflow_hub.scan_runs SET summary_personal_data_warning_checked_at = finished_at
              WHERE summary_headline = 'checked-unknown'
              """)
          .update();

      var current = config.target("16").load();
      assertThat(current.migrate().migrationsExecuted).isEqualTo(1);
      assertThat(
              jdbc.sql(
                      """
                      SELECT summary_headline, summary_personal_data_warning,
                             summary_personal_data_warning_checked_at IS NOT NULL AS checked
                      FROM workflow_hub.scan_runs ORDER BY summary_headline
                      """)
                  .query()
                  .listOfRows())
          .extracting("summary_headline", "summary_personal_data_warning", "checked")
          .containsExactly(
              tuple("checked-unknown", null, true),
              tuple("negative", null, false),
              tuple("positive", true, true),
              tuple("unchecked", null, false));
      assertThat(current.migrate().migrationsExecuted).isZero();
    }
  }
}
