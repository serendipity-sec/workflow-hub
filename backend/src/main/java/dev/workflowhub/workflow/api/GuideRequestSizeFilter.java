package dev.workflowhub.workflow.api;

import dev.workflowhub.common.api.ApiErrorWriter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import org.springframework.core.annotation.Order;
import org.springframework.http.server.PathContainer;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

/** Content-Length가 없거나 틀려도 JSON 바인딩 전에 요청 본문 크기를 제한한다. */
@Component
@Order(-99)
public class GuideRequestSizeFilter extends OncePerRequestFilter {
  static final int MAX_BYTES = 1024 * 1024;
  private static final PathPattern PATH =
      PathPatternParser.defaultInstance.parse(
          "/api/workflows/{workflowId}/versions/{versionId}/guide");
  private static final PathPattern ACTION =
      PathPatternParser.defaultInstance.parse(
          "/api/workflows/{workflowId}/versions/{versionId}/guide/{action:generate|copy}");
  private final ApiErrorWriter errors;

  public GuideRequestSizeFilter(ApiErrorWriter errors) {
    this.errors = errors;
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    PathContainer path =
        PathContainer.parsePath(
            request.getRequestURI().substring(request.getContextPath().length()));
    String method = request.getMethod();
    boolean edit = "PATCH".equals(method) && PATH.matches(path);
    boolean action = "POST".equals(method) && ACTION.matches(path);
    return !(edit || action);
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    if (request.getContentLengthLong() > MAX_BYTES) {
      reject(response);
      return;
    }
    byte[] body = request.getInputStream().readNBytes(MAX_BYTES + 1);
    if (body.length > MAX_BYTES) {
      reject(response);
      return;
    }
    chain.doFilter(new BufferedRequest(request, body), response);
  }

  private void reject(HttpServletResponse response) throws IOException {
    errors.write(response, 413, "GUIDE_REQUEST_TOO_LARGE", "Guide request exceeds 1 MiB");
  }

  private static final class BufferedRequest extends HttpServletRequestWrapper {
    private final byte[] body;

    BufferedRequest(HttpServletRequest request, byte[] body) {
      super(request);
      this.body = body;
    }

    @Override
    public ServletInputStream getInputStream() {
      ByteArrayInputStream stream = new ByteArrayInputStream(body);
      return new ServletInputStream() {
        @Override
        public int read() {
          return stream.read();
        }

        @Override
        public int read(byte[] b, int off, int len) {
          return stream.read(b, off, len);
        }

        @Override
        public boolean isFinished() {
          return stream.available() == 0;
        }

        @Override
        public boolean isReady() {
          return true;
        }

        @Override
        public void setReadListener(ReadListener listener) {
          throw new IllegalStateException("Nonblocking input is not supported");
        }
      };
    }

    @Override
    public BufferedReader getReader() {
      String encoding = getCharacterEncoding();
      Charset charset = encoding == null ? StandardCharsets.UTF_8 : Charset.forName(encoding);
      return new BufferedReader(new InputStreamReader(getInputStream(), charset));
    }
  }
}
