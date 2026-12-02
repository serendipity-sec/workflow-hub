package dev.workflowhub.workflow.service;

import org.springframework.http.HttpStatus;

public class WorkflowPublicationException extends RuntimeException {
  private final HttpStatus status;
  private final String code;

  WorkflowPublicationException(HttpStatus status, String code, String message) {
    super(message);
    this.status = status;
    this.code = code;
  }

  public HttpStatus status() {
    return status;
  }

  public String code() {
    return code;
  }
}
