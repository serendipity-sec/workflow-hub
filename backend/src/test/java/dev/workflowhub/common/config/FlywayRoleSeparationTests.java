package dev.workflowhub.common.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.WorkflowHubApplication;
import dev.workflowhub.analysis.AutoScanTestSupport;
import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationInfo;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.context.support.StandardServletEnvironment;
import org.testcontainers.postgresql.PostgreSQLContainer;

/** Flyway 마이그레이션 계정과 런타임 DB 계정 분리·권한 경계·폴백·업그레이드 검증(#68). */
@ExtendWith(OutputCaptureExtension.class)
class FlywayRoleSeparationTests {
  private static final String OWNER = "role-separation-owner";
  private static final byte[] WORKFLOW_V1 =
      """
      {
        "name": "Role test flow",
        "nodes": [
          {"id":"a","name":"Start","type":"n8n-nodes-base.manualTrigger","parameters":{}}
        ],
        "connections": {}
      }
      """
          .getBytes(StandardCharsets.UTF_8);
  private static final byte[] WORKFLOW_V1_1 =
      """
      {
        "name": "Role test flow updated",
        "nodes": [
          {"id":"a","name":"Start","type":"n8n-nodes-base.manualTrigger","parameters":{}},
          {"id":"b","name":"Step","type":"n8n-nodes-base.noOp","parameters":{}}
        ],
        "connections": {"Start":{"main":[[{"node":"Step","type":"main","index":0}]]}}
      }
      """
          .getBytes(StandardCharsets.UTF_8);

  private static PostgreSQLContainer postgres;

  @TestConfiguration(proxyBeanMethods = false)
  static class TestDoubles {
    @Bean
    @Primary
    InMemoryWorkflowObjectStore inMemoryWorkflowObjectStore() {
      return new InMemoryWorkflowObjectStore();
    }

    @Bean
    @Primary
    InMemoryScanTaskQueue inMemoryScanTaskQueue() {
      return new InMemoryScanTaskQueue();
    }
  }

  @BeforeAll
  static void startPostgres() {
    postgres = new PostgreSQLContainer("postgres:17-alpine");
    postgres.start();
  }

  @AfterAll
  static void stopPostgres() {
    if (postgres != null) {
      postgres.stop();
    }
  }

  @Test
  void separatedRolesSupportRepresentativeFlowsRefuseDdlAndGrantFutureTables() throws Exception {
    String db = "separated_db";
    String migrator = "wh_migrator";
    String migratorPw = "migrator-pass-1";
    String runtime = "wh_runtime";
    String runtimePw = "runtime-pass-1";
    createDatabaseAndRoles(db, migrator, migratorPw, runtime, runtimePw);

    Map<String, Object> env =
        baseProperties(jdbcUrl(db), runtime, runtimePw, migrator, migratorPw, "true");
    try (ConfigurableApplicationContext ctx = startApp(env)) {
      JdbcClient runtimeJdbc = ctx.getBean(JdbcClient.class);
      assertThat(runtimeJdbc.sql("SELECT current_user").query(String.class).single())
          .isEqualTo(runtime);
      assertThat(
              runtimeJdbc
                  .sql(
                      """
                      SELECT tableowner FROM pg_tables
                      WHERE schemaname = 'workflow_hub' AND tablename = 'workflows'
                      """)
                  .query(String.class)
                  .single())
          .isEqualTo(migrator);

      MockMvc mvc =
          MockMvcBuilders.webAppContextSetup((WebApplicationContext) ctx)
              .apply(springSecurity())
              .build();

      // 1. 업로드 (v1 + 자동 검사)
      MvcResult uploadRes =
          mvc.perform(
                  multipart("/api/workflows")
                      .file(
                          new MockMultipartFile(
                              "file", "flow.json", "application/json", WORKFLOW_V1))
                      .header("Idempotency-Key", "sep-upload-1")
                      .with(owner()))
              .andExpect(status().isCreated())
              .andExpect(jsonPath("$.data.versionLabel").value("v1"))
              .andReturn();
      String workflowId = read(uploadRes, "$.data.workflowId");
      String v1Id = read(uploadRes, "$.data.versionId");
      AutoScanTestSupport.awaitDispatched(runtimeJdbc, UUID.fromString(v1Id));

      // 2. 비교 + 버전 등록 (v1.1 + 자동 검사)
      MvcResult compareRes =
          mvc.perform(
                  multipart(
                          "/api/workflows/{workflowId}/versions/{versionId}/comparisons",
                          workflowId,
                          v1Id)
                      .file(
                          new MockMultipartFile(
                              "file", "flow-v1.1.json", "application/json", WORKFLOW_V1_1))
                      .with(owner()))
              .andExpect(status().isOk())
              .andReturn();
      String comparisonId = read(compareRes, "$.data.comparisonId");

      MvcResult registerRes =
          mvc.perform(
                  post("/api/workflows/{workflowId}/versions", workflowId)
                      .header("Idempotency-Key", "sep-register-1")
                      .contentType(MediaType.APPLICATION_JSON)
                      .content(
                          "{\"comparisonId\":\"" + comparisonId + "\",\"updateType\":\"MINOR\"}")
                      .with(owner()))
              .andExpect(status().isCreated())
              .andExpect(jsonPath("$.data.versionLabel").value("v1.1"))
              .andReturn();
      String v11Id = read(registerRes, "$.data.versionId");
      AutoScanTestSupport.awaitDispatched(runtimeJdbc, UUID.fromString(v11Id));

      // 3. 삭제 (v1.1 + 진행 중 자동 검사 취소)
      mvc.perform(
              delete("/api/workflows/{workflowId}/versions/{versionId}", workflowId, v11Id)
                  .with(owner()))
          .andExpect(status().isOk())
          .andExpect(jsonPath("$.data.workflowDeleted").value(false));

      // 4. 복구 (v1.1)
      mvc.perform(
              post("/api/workflows/{workflowId}/versions/{versionId}/restore", workflowId, v11Id)
                  .with(owner()))
          .andExpect(status().isOk())
          .andExpect(jsonPath("$.data.restoredVersionIds[0]").value(v11Id));

      // 5. 수동 보안 검사 요청 (삭제 시 자동 검사가 취소되어 새 요청이 수락된다)
      mvc.perform(
              post("/api/workflows/{workflowId}/versions/{versionId}/scans", workflowId, v11Id)
                  .header("Idempotency-Key", "sep-scan-1")
                  .with(owner()))
          .andExpect(status().isAccepted())
          .andExpect(jsonPath("$.data.executionStatus").value("queued"));

      // 런타임 계정의 DDL, TRUNCATE, Flyway 이력 접근은 모두 42501(insufficient_privilege)로 거부된다.
      assertInsufficientPrivilege(
          () -> runtimeJdbc.sql("CREATE TABLE workflow_hub.evil_table (id integer)").update());
      assertInsufficientPrivilege(
          () -> runtimeJdbc.sql("CREATE TABLE public.evil_table (id integer)").update());
      assertInsufficientPrivilege(
          () ->
              runtimeJdbc.sql("ALTER TABLE workflow_hub.workflows ADD COLUMN evil text").update());
      assertInsufficientPrivilege(
          () -> runtimeJdbc.sql("DROP TABLE workflow_hub.workflows").update());
      assertInsufficientPrivilege(
          () -> runtimeJdbc.sql("TRUNCATE TABLE workflow_hub.workflows CASCADE").update());
      assertInsufficientPrivilege(
          () ->
              runtimeJdbc
                  .sql("SELECT count(*) FROM workflow_hub.flyway_schema_history")
                  .query(Long.class)
                  .single());

      // CREATE, TRUNCATE, REFERENCES, TRIGGER 권한이 부여되지 않았음을 카탈로그에서도 확인한다.
      assertThat(
              runtimeJdbc
                  .sql("SELECT has_schema_privilege(current_user, 'workflow_hub', 'CREATE')")
                  .query(Boolean.class)
                  .single())
          .isFalse();
      for (String forbidden : new String[] {"TRUNCATE", "REFERENCES", "TRIGGER"}) {
        assertThat(
                runtimeJdbc
                    .sql(
                        "SELECT has_table_privilege(current_user, 'workflow_hub.workflows', :priv)")
                    .param("priv", forbidden)
                    .query(Boolean.class)
                    .single())
            .as("forbidden table privilege %s", forbidden)
            .isFalse();
      }

      // V12 이후 마이그레이션 계정이 새 테이블을 만들면 별도 GRANT 없이 런타임 계정이 DML을 수행할 수 있다.
      JdbcClient migratorJdbc = jdbcFor(db, migrator, migratorPw);
      migratorJdbc
          .sql(
              """
              CREATE TABLE workflow_hub.future_v13_probe (
                  id integer PRIMARY KEY,
                  label text NOT NULL
              )
              """)
          .update();

      runtimeJdbc
          .sql("INSERT INTO workflow_hub.future_v13_probe (id, label) VALUES (1, 'created')")
          .update();
      assertThat(
              runtimeJdbc
                  .sql("SELECT label FROM workflow_hub.future_v13_probe WHERE id = 1")
                  .query(String.class)
                  .single())
          .isEqualTo("created");
      runtimeJdbc
          .sql("UPDATE workflow_hub.future_v13_probe SET label = 'updated' WHERE id = 1")
          .update();
      assertThat(
              runtimeJdbc
                  .sql("SELECT label FROM workflow_hub.future_v13_probe WHERE id = 1")
                  .query(String.class)
                  .single())
          .isEqualTo("updated");
      assertThat(runtimeJdbc.sql("DELETE FROM workflow_hub.future_v13_probe WHERE id = 1").update())
          .isEqualTo(1);
      assertInsufficientPrivilege(
          () -> runtimeJdbc.sql("TRUNCATE TABLE workflow_hub.future_v13_probe").update());
      assertInsufficientPrivilege(
          () -> runtimeJdbc.sql("DROP TABLE workflow_hub.future_v13_probe").update());
    }
  }

  @Test
  void fallsBackToRuntimeAccountWhenMigrationCredentialsAreOmittedOrBlank() {
    String dbOmitted = "single_omitted_db";
    String singleRole = "wh_single";
    String singlePw = "single-pass-1";
    createSingleRoleDatabase(dbOmitted, singleRole, singlePw);

    Map<String, Object> omittedEnv =
        baseProperties(jdbcUrl(dbOmitted), singleRole, singlePw, null, null, "true");
    try (ConfigurableApplicationContext ctx = startApp(omittedEnv)) {
      JdbcClient jdbc = ctx.getBean(JdbcClient.class);
      assertThat(
              jdbc.sql(
                      """
                      SELECT tableowner FROM pg_tables
                      WHERE schemaname = 'workflow_hub' AND tablename = 'workflows'
                      """)
                  .query(String.class)
                  .single())
          .isEqualTo(singleRole);
    }

    String dbBlank = "single_blank_db";
    createDatabase(dbBlank, singleRole);
    Map<String, Object> blankEnv =
        baseProperties(jdbcUrl(dbBlank), singleRole, singlePw, "", "", "true");
    try (ConfigurableApplicationContext ctx = startApp(blankEnv)) {
      JdbcClient jdbc = ctx.getBean(JdbcClient.class);
      assertThat(jdbc.sql("SELECT count(*) FROM workflow_hub.workflows").query(Long.class).single())
          .isZero();
    }
  }

  @Test
  void startsWithoutRunningMigrationsWhenFlywayIsDisabled() {
    String db = "flyway_disabled_db";
    String runtime = "wh_disabled_runtime";
    String runtimePw = "disabled-pass-1";
    adminJdbc().sql("CREATE DATABASE " + db).update();
    adminJdbc().sql("CREATE ROLE " + runtime + " LOGIN PASSWORD '" + runtimePw + "'").update();
    adminJdbc().sql("GRANT CONNECT ON DATABASE " + db + " TO " + runtime).update();

    Map<String, Object> env = baseProperties(jdbcUrl(db), runtime, runtimePw, null, null, "false");
    try (ConfigurableApplicationContext ctx = startApp(env)) {
      assertThat(ctx.getBeansOfType(Flyway.class)).isEmpty();
      JdbcClient jdbc = ctx.getBean(JdbcClient.class);
      assertThat(
              jdbc.sql(
                      """
                      SELECT EXISTS (
                          SELECT 1 FROM information_schema.schemata
                          WHERE schema_name = 'workflow_hub')
                      """)
                  .query(Boolean.class)
                  .single())
          .isFalse();
    }

    // 별도 단계에서 마이그레이션을 끝낸 DB에 마이그레이션 계정 없이 FLYWAY_ENABLED=false로 기동해도 런타임 조회가 동작한다.
    String preMigratedDb = "flyway_disabled_migrated_db";
    String migrator = "wh_disabled_migrator";
    String migratorPw = "disabled-migrator-pass-1";
    String runtime2 = "wh_disabled_runtime_2";
    String runtime2Pw = "disabled-runtime2-pass-1";
    createDatabaseAndRoles(preMigratedDb, migrator, migratorPw, runtime2, runtime2Pw);
    Flyway.configure()
        .dataSource(jdbcUrl(preMigratedDb), migrator, migratorPw)
        .defaultSchema("workflow_hub")
        .schemas("workflow_hub")
        .placeholders(Map.of("runtime.role", runtime2))
        .load()
        .migrate();

    Map<String, Object> runtimeOnlyEnv =
        baseProperties(jdbcUrl(preMigratedDb), runtime2, runtime2Pw, null, null, "false");
    try (ConfigurableApplicationContext ctx = startApp(runtimeOnlyEnv)) {
      assertThat(ctx.getBeansOfType(Flyway.class)).isEmpty();
      assertThat(
              ctx.getBean(JdbcClient.class)
                  .sql("SELECT count(*) FROM workflow_hub.workflows")
                  .query(Long.class)
                  .single())
          .isZero();
    }
  }

  @Test
  void failsStartupAndLogsCauseWithoutPasswordWhenMigrationAuthFails(CapturedOutput output) {
    String db = "auth_fail_db";
    String migrator = "wh_auth_migrator";
    String migratorPw = "correct-migrator-pass-1";
    String wrongMigratorPw = "wrong-migrator-secret-marker-98765";
    String runtime = "wh_auth_runtime";
    String runtimePw = "runtime-secret-marker-12345";
    createDatabaseAndRoles(db, migrator, migratorPw, runtime, runtimePw);

    Map<String, Object> env =
        baseProperties(jdbcUrl(db), runtime, runtimePw, migrator, wrongMigratorPw, "true");
    assertThatThrownBy(
            () -> {
              try (ConfigurableApplicationContext ignored = startApp(env)) {
                // 인증 실패로 시작이 중단되어야 한다.
              }
            })
        .rootCause()
        .isInstanceOfSatisfying(
            SQLException.class, error -> assertThat(error.getSQLState()).isEqualTo("28P01"));

    assertThat(output.getAll())
        .contains("password authentication failed")
        .contains(migrator)
        .doesNotContain(wrongMigratorPw)
        .doesNotContain(runtimePw);
  }

  @Test
  void rejectsMigrationPasswordWithoutUsernameAndInvalidRuntimeRoleName(CapturedOutput output) {
    String db = "misconfig_db";
    String role = "wh_misconfig";
    String rolePw = "misconfig-pass-1";
    String orphanPw = "orphan-migration-secret-55555";
    createSingleRoleDatabase(db, role, rolePw);

    Map<String, Object> orphanPasswordEnv =
        baseProperties(jdbcUrl(db), role, rolePw, "", orphanPw, "true");
    assertThatThrownBy(
            () -> {
              try (ConfigurableApplicationContext ignored = startApp(orphanPasswordEnv)) {
                // 계정 없는 비밀번호 단독 설정은 시작이 중단되어야 한다.
              }
            })
        .hasRootCauseInstanceOf(IllegalStateException.class)
        .hasRootCauseMessage(
            "DATABASE_MIGRATION_USERNAME must be set when DATABASE_MIGRATION_PASSWORD is provided");
    assertThat(output.getAll()).doesNotContain(orphanPw);

    Map<String, Object> unsafeRoleEnv =
        baseProperties(jdbcUrl(db), role, rolePw, null, null, "true");
    unsafeRoleEnv.put(
        "spring.flyway.placeholders.runtime.role", "bad'; DROP SCHEMA workflow_hub;--");
    assertThatThrownBy(
            () -> {
              try (ConfigurableApplicationContext ignored = startApp(unsafeRoleEnv)) {
                // 안전하지 않은 role placeholder는 시작이 중단되어야 한다.
              }
            })
        .hasRootCauseInstanceOf(IllegalStateException.class)
        .hasRootCauseMessage("Invalid PostgreSQL role name for Flyway placeholder 'runtime.role'");
  }

  @Test
  void overridesRuntimeRolePlaceholderViaSpringEnvironmentVariable() {
    String db = "env_override_db";
    String migrator = "wh_override_migrator";
    String migratorPw = "override-migrator-pass-1";
    String connectionUser = "wh_override_conn";
    String connectionPw = "override-conn-pass-1";
    String targetRole = "wh_override_target";
    String targetPw = "override-target-pass-1";
    createDatabaseAndRoles(db, migrator, migratorPw, connectionUser, connectionPw);
    adminJdbc().sql("CREATE ROLE " + targetRole + " LOGIN PASSWORD '" + targetPw + "'").update();
    adminJdbc().sql("GRANT CONNECT ON DATABASE " + db + " TO " + targetRole).update();

    Map<String, Object> props =
        baseProperties(jdbcUrl(db), connectionUser, connectionPw, migrator, migratorPw, "true");
    Map<String, Object> systemEnv = Map.of("SPRING_FLYWAY_PLACEHOLDERS_RUNTIME_ROLE", targetRole);
    try (ConfigurableApplicationContext ignored = startApp(props, systemEnv)) {
      JdbcClient targetJdbc = jdbcFor(db, targetRole, targetPw);
      assertThat(
              targetJdbc
                  .sql("SELECT count(*) FROM workflow_hub.workflows")
                  .query(Long.class)
                  .single())
          .isZero();
      JdbcClient connJdbc = jdbcFor(db, connectionUser, connectionPw);
      assertInsufficientPrivilege(
          () ->
              connJdbc
                  .sql("SELECT count(*) FROM workflow_hub.workflows")
                  .query(Long.class)
                  .single());
    }
  }

  @Test
  void upgradesExistingV1ToV11DatabasePreservingDataAndExistingGrants() {
    String db = "upgrade_v11_db";
    String migrator = "wh_upgrade_migrator";
    String migratorPw = "upgrade-migrator-pass-1";
    String runtime = "wh_upgrade_runtime";
    String runtimePw = "upgrade-runtime-pass-1";
    String observer = "wh_upgrade_observer";
    String observerPw = "upgrade-observer-pass-1";
    createDatabaseAndRoles(db, migrator, migratorPw, runtime, runtimePw);
    adminJdbc().sql("CREATE ROLE " + observer + " LOGIN PASSWORD '" + observerPw + "'").update();
    adminJdbc().sql("GRANT CONNECT ON DATABASE " + db + " TO " + observer).update();

    Flyway v11 =
        Flyway.configure()
            .dataSource(jdbcUrl(db), migrator, migratorPw)
            .defaultSchema("workflow_hub")
            .schemas("workflow_hub")
            .target("11")
            .load();
    assertThat(v11.migrate().migrationsExecuted).isEqualTo(11);

    JdbcClient migratorJdbc = jdbcFor(db, migrator, migratorPw);
    UUID workflowId = UUID.randomUUID();
    migratorJdbc
        .sql(
            """
            INSERT INTO workflow_hub.workflows (id, owner_id, title)
            VALUES (:id, 'existing-owner', 'Existing V11 workflow')
            """)
        .param("id", workflowId)
        .update();
    migratorJdbc
        .sql(
            """
            INSERT INTO workflow_hub.workflow_versions (workflow_id, version, s3_object_key)
            VALUES (:id, 'v1', 'workflows/existing/v1.json')
            """)
        .param("id", workflowId)
        .update();
    migratorJdbc.sql("GRANT USAGE ON SCHEMA workflow_hub TO " + observer).update();
    migratorJdbc.sql("GRANT SELECT ON workflow_hub.workflows TO " + observer).update();

    Flyway current =
        Flyway.configure()
            .dataSource(jdbcUrl(db), migrator, migratorPw)
            .defaultSchema("workflow_hub")
            .schemas("workflow_hub")
            .placeholders(Map.of("runtime.role", runtime))
            .load();
    var pending = current.info().pending();
    assertThat(pending)
        .extracting(MigrationInfo::getScript)
        .contains(
            "V12__grant_runtime_role_privileges.sql",
            "V13__create_workflow_version_publications.sql");
    assertThat(current.migrate().migrationsExecuted).isEqualTo(pending.length);
    assertThat(current.migrate().migrationsExecuted).isZero();

    // 기존 데이터와 기존 역할(observer)의 권한이 그대로 유지된다.
    JdbcClient observerJdbc = jdbcFor(db, observer, observerPw);
    assertThat(
            observerJdbc
                .sql("SELECT title FROM workflow_hub.workflows WHERE id = :id")
                .param("id", workflowId)
                .query(String.class)
                .single())
        .isEqualTo("Existing V11 workflow");

    // 런타임 계정도 기존 데이터를 읽고 쓸 수 있으며 DDL·TRUNCATE·이력 테이블 접근은 거부된다.
    JdbcClient runtimeJdbc = jdbcFor(db, runtime, runtimePw);
    assertThat(
            runtimeJdbc
                .sql(
                    """
                    SELECT bool_and(has_table_privilege('workflow_hub.workflow_version_publications', privilege))
                    FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) AS grants(privilege)
                    """)
                .query(Boolean.class)
                .single())
        .isTrue();
    assertThat(
            runtimeJdbc
                .sql(
                    """
                    SELECT version FROM workflow_hub.workflow_versions
                    WHERE workflow_id = :id
                    """)
                .param("id", workflowId)
                .query(String.class)
                .single())
        .isEqualTo("v1");
    assertThat(
            runtimeJdbc
                .sql("UPDATE workflow_hub.workflows SET title = :title WHERE id = :id")
                .param("title", "Updated by runtime")
                .param("id", workflowId)
                .update())
        .isEqualTo(1);
    assertInsufficientPrivilege(
        () -> runtimeJdbc.sql("TRUNCATE TABLE workflow_hub.workflows CASCADE").update());
    assertInsufficientPrivilege(
        () -> runtimeJdbc.sql("ALTER TABLE workflow_hub.workflows ADD COLUMN evil text").update());
    assertInsufficientPrivilege(
        () -> runtimeJdbc.sql("DROP TABLE workflow_hub.workflows").update());
    assertInsufficientPrivilege(
        () ->
            runtimeJdbc
                .sql("SELECT count(*) FROM workflow_hub.flyway_schema_history")
                .query(Long.class)
                .single());
  }

  private static ConfigurableApplicationContext startApp(Map<String, Object> properties) {
    return startApp(properties, Map.of());
  }

  private static ConfigurableApplicationContext startApp(
      Map<String, Object> properties, Map<String, Object> systemEnvOverrides) {
    // 셸에 export된 DATABASE_*/FLYWAY_*가 테스트를 덮어쓰지 못하게 제거하고 application.yaml의 환경변수 매핑을 직접 검증한다.
    StandardServletEnvironment environment =
        new StandardServletEnvironment() {
          @Override
          protected void customizePropertySources(MutablePropertySources propertySources) {
            super.customizePropertySources(propertySources);
            Map<String, Object> filteredEnv = new LinkedHashMap<>();
            getSystemEnvironment()
                .forEach(
                    (key, value) -> {
                      String upper = key.toUpperCase(Locale.ROOT);
                      if (!upper.startsWith("DATABASE_")
                          && !upper.startsWith("FLYWAY_")
                          && !upper.startsWith("SPRING_DATASOURCE_")
                          && !upper.startsWith("SPRING_FLYWAY_")) {
                        filteredEnv.put(key, value);
                      }
                    });
            filteredEnv.putAll(systemEnvOverrides);
            propertySources.replace(
                StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                new SystemEnvironmentPropertySource(
                    StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, filteredEnv));
            propertySources.addFirst(new MapPropertySource("flywayRoleTestProperties", properties));
          }
        };
    return new SpringApplicationBuilder(WorkflowHubApplication.class, TestDoubles.class)
        .web(WebApplicationType.SERVLET)
        .environment(environment)
        .run();
  }

  private static Map<String, Object> baseProperties(
      String url,
      String username,
      String password,
      String migrationUsername,
      String migrationPassword,
      String flywayEnabled) {
    Map<String, Object> props = new LinkedHashMap<>();
    props.put("spring.config.location", "classpath:/application.yaml");
    props.put("server.port", 0);
    props.put("app.storage.bucket", "test-bucket");
    props.put("app.storage.cleanup-interval", "1h");
    props.put(
        "app.analysis.queue-url",
        "https://sqs.ap-northeast-2.amazonaws.com/000000000000/test-scan-queue");
    props.put("app.analysis.worker-tokens", "test-worker-token-primary");
    props.put("app.analysis.lease-recovery-interval", "1h");
    props.put("DATABASE_URL", url);
    props.put("DATABASE_USERNAME", username);
    props.put("DATABASE_PASSWORD", password);
    props.put("FLYWAY_ENABLED", flywayEnabled);
    if (migrationUsername != null) {
      props.put("DATABASE_MIGRATION_USERNAME", migrationUsername);
    }
    if (migrationPassword != null) {
      props.put("DATABASE_MIGRATION_PASSWORD", migrationPassword);
    }
    return props;
  }

  private static void createDatabaseAndRoles(
      String db, String migrator, String migratorPw, String runtime, String runtimePw) {
    JdbcClient admin = adminJdbc();
    admin.sql("CREATE DATABASE " + db).update();
    admin.sql("CREATE ROLE " + migrator + " LOGIN PASSWORD '" + migratorPw + "'").update();
    admin.sql("CREATE ROLE " + runtime + " LOGIN PASSWORD '" + runtimePw + "'").update();
    admin.sql("GRANT CONNECT, CREATE ON DATABASE " + db + " TO " + migrator).update();
    admin.sql("GRANT CONNECT ON DATABASE " + db + " TO " + runtime).update();
  }

  private static void createSingleRoleDatabase(String db, String role, String password) {
    JdbcClient admin = adminJdbc();
    admin.sql("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'").update();
    createDatabase(db, role);
  }

  private static void createDatabase(String db, String ownerRole) {
    JdbcClient admin = adminJdbc();
    admin.sql("CREATE DATABASE " + db).update();
    admin.sql("GRANT CONNECT, CREATE ON DATABASE " + db + " TO " + ownerRole).update();
  }

  private static JdbcClient adminJdbc() {
    return JdbcClient.create(
        new DriverManagerDataSource(
            postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword()));
  }

  private static JdbcClient jdbcFor(String db, String user, String password) {
    return JdbcClient.create(new DriverManagerDataSource(jdbcUrl(db), user, password));
  }

  private static String jdbcUrl(String db) {
    return "jdbc:postgresql://"
        + postgres.getHost()
        + ":"
        + postgres.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT)
        + "/"
        + db;
  }

  private static RequestPostProcessor owner() {
    return jwt().jwt(j -> j.subject(OWNER));
  }

  private static String read(MvcResult result, String path) throws Exception {
    return JsonPath.read(result.getResponse().getContentAsString(), path);
  }

  private static void assertInsufficientPrivilege(Runnable action) {
    assertThatThrownBy(action::run)
        .rootCause()
        .isInstanceOfSatisfying(
            SQLException.class, error -> assertThat(error.getSQLState()).isEqualTo("42501"));
  }
}
