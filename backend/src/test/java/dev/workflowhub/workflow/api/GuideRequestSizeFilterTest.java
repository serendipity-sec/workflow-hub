package dev.workflowhub.workflow.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import dev.workflowhub.common.api.ApiErrorWriter;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class GuideRequestSizeFilterTest {
  private static final String PATH = "/api/workflows/one/versions/two/guide";
  private final ApiErrorWriter errors = mock(ApiErrorWriter.class);
  private final GuideRequestSizeFilter filter = new GuideRequestSizeFilter(errors);

  @Test
  void acceptsExactlyOneMibAndReplaysUnchangedBytes() throws Exception {
    byte[] bytes = new byte[GuideRequestSizeFilter.MAX_BYTES];
    Arrays.fill(bytes, (byte) 'a');
    MockHttpServletRequest request = request(bytes, -1);
    MockHttpServletResponse response = new MockHttpServletResponse();
    AtomicBoolean reached = new AtomicBoolean();
    filter.doFilter(
        request,
        response,
        (wrapped, ignored) -> {
          reached.set(true);
          assertThat(((HttpServletRequest) wrapped).getInputStream().readAllBytes())
              .isEqualTo(bytes);
        });
    assertThat(reached).isTrue();
    verify(errors, never())
        .write(response, 413, "GUIDE_REQUEST_TOO_LARGE", "Guide request exceeds 1 MiB");
  }

  @Test
  void rejectsOversizedUnknownOrIncorrectLengthBeforeHandler() throws Exception {
    for (long declared : new long[] {-1, 10, GuideRequestSizeFilter.MAX_BYTES + 1L}) {
      byte[] bytes = new byte[GuideRequestSizeFilter.MAX_BYTES + 1];
      MockHttpServletRequest request = request(bytes, declared);
      MockHttpServletResponse response = new MockHttpServletResponse();
      AtomicBoolean reached = new AtomicBoolean();
      filter.doFilter(request, response, (ignored, ignoredResponse) -> reached.set(true));
      assertThat(reached).isFalse();
      verify(errors).write(response, 413, "GUIDE_REQUEST_TOO_LARGE", "Guide request exceeds 1 MiB");
    }
  }

  @Test
  void rejectsOversizedMatrixParameterPath() throws Exception {
    MockHttpServletRequest request = request(new byte[GuideRequestSizeFilter.MAX_BYTES + 1], -1);
    request.setRequestURI(PATH + ";x=y");
    MockHttpServletResponse response = new MockHttpServletResponse();
    AtomicBoolean reached = new AtomicBoolean();
    filter.doFilter(request, response, (ignored, ignoredResponse) -> reached.set(true));
    assertThat(reached).isFalse();
    verify(errors).write(response, 413, "GUIDE_REQUEST_TOO_LARGE", "Guide request exceeds 1 MiB");
  }

  @Test
  void rejectsEncodedRouteWithContextPathAndUnknownLength() throws Exception {
    for (String uri :
        new String[] {
          "/ctx/api/%77orkflows/one/versions/two/%67uide",
          "/ctx/api/workflows/%6fne/versions/two/g%75ide;x=y",
          "/ctx/api/workflows;v=1/one/versions/two/guide"
        }) {
      MockHttpServletRequest request = request(new byte[GuideRequestSizeFilter.MAX_BYTES + 1], -1);
      request.setContextPath("/ctx");
      request.setRequestURI(uri);
      MockHttpServletResponse response = new MockHttpServletResponse();
      AtomicBoolean reached = new AtomicBoolean();
      filter.doFilter(request, response, (ignored, ignoredResponse) -> reached.set(true));
      assertThat(reached).as(uri).isFalse();
      verify(errors).write(response, 413, "GUIDE_REQUEST_TOO_LARGE", "Guide request exceeds 1 MiB");
    }
  }

  @Test
  void doesNotLimitEncodedOtherEndpoint() throws Exception {
    MockHttpServletRequest request = request(new byte[GuideRequestSizeFilter.MAX_BYTES + 1], -1);
    request.setRequestURI("/api/workflows/one/versions/two/%67uide/copy");
    AtomicBoolean reached = new AtomicBoolean();
    filter.doFilter(
        request, new MockHttpServletResponse(), (ignored, response) -> reached.set(true));
    assertThat(reached).isTrue();
  }

  @Test
  void doesNotLimitOtherEndpoints() throws Exception {
    MockHttpServletRequest request = request(new byte[GuideRequestSizeFilter.MAX_BYTES + 1], -1);
    request.setRequestURI(PATH + "/copy");
    AtomicBoolean reached = new AtomicBoolean();
    filter.doFilter(
        request, new MockHttpServletResponse(), (ignored, response) -> reached.set(true));
    assertThat(reached).isTrue();
  }

  @Test
  void limitsGenerateAndCopyPostsButNotOtherMethods() throws Exception {
    for (String action : new String[] {"/generate", "/copy"}) {
      MockHttpServletRequest request = request(new byte[GuideRequestSizeFilter.MAX_BYTES + 1], -1);
      request.setMethod("POST");
      request.setRequestURI(PATH + action);
      AtomicBoolean reached = new AtomicBoolean();
      filter.doFilter(
          request, new MockHttpServletResponse(), (ignored, response) -> reached.set(true));
      assertThat(reached).isFalse();
    }
    MockHttpServletRequest read = request(new byte[GuideRequestSizeFilter.MAX_BYTES + 1], -1);
    read.setMethod("GET");
    AtomicBoolean reached = new AtomicBoolean();
    filter.doFilter(read, new MockHttpServletResponse(), (ignored, response) -> reached.set(true));
    assertThat(reached).isTrue();
  }

  private static MockHttpServletRequest request(byte[] content, long length) {
    MockHttpServletRequest request =
        new MockHttpServletRequest() {
          @Override
          public long getContentLengthLong() {
            return length;
          }
        };
    request.setMethod("PATCH");
    request.setRequestURI(PATH);
    request.setContent(content);
    return request;
  }
}
