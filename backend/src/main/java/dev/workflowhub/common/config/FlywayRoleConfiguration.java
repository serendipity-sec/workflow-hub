package dev.workflowhub.common.config;

import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.flyway.autoconfigure.FlywayConfigurationCustomizer;
import org.springframework.boot.flyway.autoconfigure.FlywayConnectionDetails;
import org.springframework.boot.flyway.autoconfigure.FlywayProperties;
import org.springframework.boot.jdbc.autoconfigure.JdbcConnectionDetails;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.StringUtils;

/**
 * Flyway 마이그레이션 계정과 런타임 계정을 분리한다(#68).
 *
 * <p>Spring Boot의 기본 {@code FlywayConnectionDetails}는 빈 문자열도 별도 계정 지정으로 취급하므로, {@code
 * DATABASE_MIGRATION_USERNAME}이 비어 있으면 {@code null}을 반환해 런타임 datasource를 그대로 쓴다.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnBooleanProperty(name = "spring.flyway.enabled", matchIfMissing = true)
@EnableConfigurationProperties(FlywayProperties.class)
public class FlywayRoleConfiguration {
  private static final Logger log = LoggerFactory.getLogger(FlywayRoleConfiguration.class);
  // 점(.)을 쓰면 SPRING_FLYWAY_PLACEHOLDERS_RUNTIME_ROLE 환경변수와 Spring 프로퍼티 키가 정확히 일치한다.
  private static final String RUNTIME_ROLE_PLACEHOLDER = "runtime.role";
  private static final Pattern SAFE_ROLE_NAME = Pattern.compile("[A-Za-z0-9_.-]{1,63}");

  @Bean
  FlywayConnectionDetails flywayConnectionDetails(FlywayProperties properties) {
    String user = blankToNull(properties.getUser());
    String password = properties.getPassword();
    String url = blankToNull(properties.getUrl());
    String driverClassName = blankToNull(properties.getDriverClassName());
    if (user == null && StringUtils.hasText(password)) {
      throw new IllegalStateException(
          "DATABASE_MIGRATION_USERNAME must be set when DATABASE_MIGRATION_PASSWORD is provided");
    }
    return new FlywayConnectionDetails() {
      @Override
      public @Nullable String getUsername() {
        return user;
      }

      @Override
      public @Nullable String getPassword() {
        return user != null ? (password != null ? password : "") : null;
      }

      @Override
      public @Nullable String getJdbcUrl() {
        return url;
      }

      @Override
      public @Nullable String getDriverClassName() {
        return driverClassName;
      }
    };
  }

  @Bean
  FlywayConfigurationCustomizer runtimeRolePlaceholderCustomizer(
      JdbcConnectionDetails jdbcConnectionDetails,
      FlywayConnectionDetails flywayConnectionDetails) {
    return configuration -> {
      Map<String, String> placeholders = new HashMap<>(configuration.getPlaceholders());
      String runtimeRole = blankToNull(placeholders.get(RUNTIME_ROLE_PLACEHOLDER));
      if (runtimeRole == null) {
        runtimeRole = blankToNull(jdbcConnectionDetails.getUsername());
      }
      if (runtimeRole == null) {
        throw new IllegalStateException(
            "Flyway placeholder 'runtime.role' could not be determined from DATABASE_USERNAME");
      }
      if (!SAFE_ROLE_NAME.matcher(runtimeRole).matches()) {
        throw new IllegalStateException(
            "Invalid PostgreSQL role name for Flyway placeholder 'runtime.role'");
      }
      placeholders.put(RUNTIME_ROLE_PLACEHOLDER, runtimeRole);
      configuration.placeholders(placeholders);
      String migrationUser = flywayConnectionDetails.getUsername();
      String effectiveMigrationUser =
          migrationUser != null ? migrationUser : blankToNull(jdbcConnectionDetails.getUsername());
      boolean separated =
          effectiveMigrationUser != null && !effectiveMigrationUser.equals(runtimeRole);
      log.info(
          "event=db.flyway.configured separatedRoles={} migrationUser={} runtimeRole={}",
          separated,
          effectiveMigrationUser != null ? effectiveMigrationUser : runtimeRole,
          runtimeRole);
    };
  }

  private static @Nullable String blankToNull(@Nullable String value) {
    return StringUtils.hasText(value) ? value : null;
  }
}
