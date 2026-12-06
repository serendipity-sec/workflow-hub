package dev.workflowhub.workflow.service;

import java.util.Map;
import org.springframework.http.HttpStatus;

public class WorkflowPublicationException extends RuntimeException {
  private final HttpStatus status;
  private final String code;
  private final Map<String, Object> details;

  WorkflowPublicationException(HttpStatus status, String code, String message) {
    this(status, code, message, null);
  }

  WorkflowPublicationException(
      HttpStatus status, String code, String message, Map<String, Object> details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }

  public HttpStatus status() {
    return status;
  }

  public String code() {
    return code;
  }

  public Map<String, Object> details() {
    return details;
  }
}
