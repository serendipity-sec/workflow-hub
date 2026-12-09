import { createHash } from "node:crypto";
import { z } from "zod";
import { assessmentReportSchema } from "../contracts/assessment-contract.js";
import type {
  AssessmentReport,
  FileAssessment,
} from "../contracts/assessment-contract.js";
import {
  categories,
  staticLocationSchema,
} from "../contracts/static-contract.js";
import type {
  Category,
  Finding,
  StaticLocation,
} from "../contracts/static-contract.js";
import { classifyCoverageCause } from "./coverage-policy.js";
import {
  initialServiceScope,
  serviceDiagnosticDisposition,
} from "./service-scope.js";

export const serviceReportLimits = {
  itemsPerGroup: 256,
  bytes: 3 * 1024 * 1024,
} as const;
const hash = z.string().regex(/^[a-f0-9]{64}$/);
const count = z.int().nonnegative();
const text = z.string().min(1).max(512);
const groups = [
  "findings",
  "observations",
  "analysisGaps",
  "environmentChecks",
  "scopeNotes",
] as const;
type DiagnosticGroup = "analysisGaps" | "environmentChecks" | "scopeNotes";
const categoryNames: Record<Category, string> = {
  secrets: "비밀정보",
  pii: "개인정보",
  request_auth: "요청자 검증",
  egress: "외부 전송",
  ssrf: "요청 목적지",
  sql: "SQL 입력",
  code_execution: "명령·코드 실행",
  transport: "통신 설정",
  output: "응답·로그",
  dependencies: "의존성과 권한",
};
const actions: Record<Category, string> = {
  secrets:
    "실제 키인지 확인하고 노출된 키는 폐기·교체하세요. 파일에는 자격 증명 참조를 사용하세요.",
  pii: "업무에 필요한 개인정보만 남기고 고정 예시 데이터와 전송·출력 필드를 검토하세요.",
  request_auth:
    "요청자를 확인하는 인증과 권한 검사를 구성하고 허용·거부 사례를 확인하세요.",
  egress:
    "수신 대상과 업무 목적을 확인하고 필요한 데이터만 허용된 곳에 보내세요.",
  ssrf: "허용한 요청 origin을 고정하고 DNS·리다이렉트·내부망 접근 제한을 확인하세요.",
  sql: "SQL 구조와 식별자를 고정하고 외부 입력은 값 매개변수로 바인딩하세요.",
  code_execution:
    "외부 입력을 명령 문자열에 합치지 말고 실행 기능과 운영 권한을 제한하세요.",
  transport:
    "인증서 검증과 암호화된 통신을 사용하고 URL에서 인증정보를 제거하세요.",
  output:
    "응답·메시지·로그에는 필요한 필드만 포함하고 열람 대상과 보존 기간을 확인하세요.",
  dependencies:
    "실제 설치 패키지와 하위 워크플로, 파일·SSH·도구의 실행 권한을 확인하세요.",
};

type DiagnosticDescription = {
  group: DiagnosticGroup;
  title: string;
  explanation: string;
  action: string;
};
const diagnosticDescriptions = new Map<string, DiagnosticDescription>();
const extendedDiagnosticDescriptions = new Map<string, DiagnosticDescription>();
function describeInto(
  target: Map<string, DiagnosticDescription>,
  codes: readonly string[],
  group: DiagnosticGroup,
  title: string,
  explanation: string,
  action: string,
): void {
  for (const code of codes)
    target.set(code, { group, title, explanation, action });
}
function describe(
  codes: readonly string[],
  group: DiagnosticGroup,
  title: string,
  explanation: string,
  action: string,
): void {
  describeInto(
    diagnosticDescriptions,
    codes,
    group,
    title,
    explanation,
    action,
  );
}
function describeExtended(
  codes: readonly string[],
  group: DiagnosticGroup,
  title: string,
  explanation: string,
  action: string,
): void {
  describeInto(
    extendedDiagnosticDescriptions,
    codes,
    group,
    title,
    explanation,
    action,
  );
}
describe(
  [
    "runtime_evidence_missing",
    "database_runtime_schema_and_permissions_unverified",
    "database_match_columns_and_effect_unverified",
    "database_filter_and_result_scope_unverified",
    "database_deletion_scope_unverified",
    "filesystem_permissions_and_path_scope_unverified",
    "remote_host_permissions_and_directory_unverified",
    "ai_runtime_invocation_and_permissions_unverified",
    "model_tool_query_and_execution_unverified",
    // Historical description only; 0.12.3 and later select the dedicated guard guidance.
    "code_guard_blocks_normal_path",
  ],
  "environmentChecks",
  "실제 실행 권한 확인",
  "JSON 설정만으로 실제 DB·파일·SSH·도구 권한과 실행 영향을 확인할 수 없습니다.",
  "운영자가 실행 계정의 최소 권한과 접근 범위를 확인하세요. 비밀키를 제출할 필요는 없습니다.",
);
describeExtended(
  ["code_guard_blocks_normal_path"],
  "scopeNotes",
  "상위 Code 가드의 정상 경로 차단",
  "상위 Code의 가드 조건이 정상 경로를 중단하는 것으로 분석됐습니다. 실제 실행 권한을 확인한 결과는 아닙니다.",
  "가드 조건(jsCode), 오류 처리와 우회 경로가 의도한 동작인지 확인하세요.",
);
describeExtended(
  ["shell_supply_chain_analysis_partial"],
  "analysisGaps",
  "셸 공급망 분석 제한",
  "명령 구문이나 분석 한도 때문에 다운로드·소스 고정·빌드의 전체 동작을 판정하지 못했습니다.",
  "다운로드와 실행 대상, 소스 고정 순서, 검증 실패 시 중단 조건을 직접 확인하세요.",
);
describe(
  [
    "dns_redirect_and_network_access_unverified",
    "destination_access_unverified",
    "redirect_destination_unverified",
    "provider_endpoint_from_credentials_unverified",
    "ai_model_endpoint_from_credentials_unverified",
  ],
  "environmentChecks",
  "실제 통신 대상 확인",
  "최종 목적지·DNS·리다이렉트·네트워크 접근은 실행 환경에 따라 달라집니다.",
  "허용 도메인과 내부망 접근 제한을 운영 환경에서 확인하세요.",
);
describe(
  [
    "trusted_policy_transfer_unresolved",
    "ai_model_transfer_policy_unresolved",
    "model_processing_and_retention_unverified",
    "recipient_identity_unresolved",
    "response_recipient_authorization_unverified",
    "instance_workflow_link_included",
  ],
  "environmentChecks",
  "수신자와 데이터 사용 정책 확인",
  "전송·응답 설정은 보이지만 수신자의 권한과 해당 데이터 사용의 허용 여부는 확인되지 않았습니다.",
  "수신 대상, 외부 AI 사용, 데이터 보존·공유 범위가 업무 정책에 맞는지 확인하세요.",
);
describe(
  [
    "transferred_data_sensitivity_unverified",
    "response_data_sensitivity_unverified",
    "read_response_classification_unverified",
    "sheet_headers_runtime_unverified",
    "sheet_empty_header_fallback_possible",
    "ai_model_invocation_and_output_unverified",
    "model_tool_invocation_unverified",
    "trigger_payload_schema_unverified",
  ],
  "environmentChecks",
  "실제 입력·응답 데이터 확인",
  "외부 서비스 응답, 시트 헤더, 모델 출력과 실제 도구 선택은 JSON 정의에 포함되지 않습니다.",
  "실제 사용 전에 데이터 구조와 전송 범위를 확인하고 필요하면 익명화한 구조 정보로 다시 검토하세요.",
);
describe(
  [
    "nlp_english_model_profile",
    "nlp_language_outside_profile",
    "nlp_metadata_formats_only",
    "nlp_program_formats_only",
    "nlp_template_literal_text_only",
    "nlp_json_string_values_only",
    "nlp_technical_entity_filtered",
    "nlp_chunked_text_profile",
  ],
  "scopeNotes",
  "개인정보 탐지의 지원 범위",
  "개인정보 검사는 지원 형식과 영어 문맥 모델을 사용합니다. 한국어 이름·주소와 모든 문맥을 포괄하지 않습니다.",
  "이 범위를 확인하고 민감한 자료를 배포할 때 사람이 한 번 더 검토하세요. 탐지 0건은 개인정보 부재를 보증하지 않습니다.",
);
describe(
  [
    "python_static_profile_limited",
    "model_attack_resistance_and_value_flow_unverified",
  ],
  "scopeNotes",
  "정적 검사로 확인하는 범위",
  "워크플로·코드·AI 모델을 실행하지 않았으며 실제 실행 결과나 모델의 공격 저항성을 시험한 결과가 아닙니다.",
  "결과를 정적 검토 근거로 사용하고 운영 환경의 실행 보증으로 사용하지 마세요.",
);
describeExtended(
  ["definition_evidence_limit"],
  "analysisGaps",
  "일부 경로 근거 표시 생략",
  "보고서 크기 한도 때문에 일부 경로의 근거 위치 표시를 생략했습니다. 탐지 결과와 비활성 노드 가정은 유지합니다.",
  "표시된 탐지 위치와 원본 워크플로의 경로를 함께 검토하세요. 생략된 근거 위치를 경로 부재로 해석하지 않습니다.",
);
describeExtended(
  ["flow_alternative_limit"],
  "analysisGaps",
  "값 흐름 경로의 분석 한도",
  "결합된 값의 대안 경로가 분석 한도를 초과하여 일부 경로를 생략했습니다. 알려진 비활성 경로 가정은 유지합니다.",
  "표시된 값의 출처와 원본 경로를 함께 검토하세요. 생략된 경로를 안전하거나 존재하지 않는 경로로 판단하지 않습니다.",
);
describe(
  [
    "code_ast_profile_limit",
    "code_source_observation_limit",
    "code_source_size_limit",
    "code_token_observation_incomplete",
    "code_transfer_budget_exceeded",
    "code_value_shape_limit",
    "constant_inference_size_limit",
    "database_mapping_limit",
    "definition_diagnostic_limit",
    "definition_finding_limit",
    "definition_origin_limit",
    "flow_budget_exceeded",
    "parameter_expression_limit",
    "sql_template_limit",
    "expression_template_limit",
    "native_field_size_limit",
    "native_input_scope_limit",
    "native_total_text_limit",
    "native_finding_limit",
    "python_ast_limit",
    "python_alias_analysis_limit",
  ],
  "analysisGaps",
  "검사 처리 한도에 도달",
  "일부 경로·필드·코드가 검사 시간·크기·복잡도 한도 안에서 분석되지 못했습니다.",
  "표시된 위치를 수동 검토하거나 업무 의미를 유지해 나눈 정의로 재검사하세요. 누락 부분을 정상으로 계산하지 않습니다.",
);
describe(
  [
    "code_parse_unavailable",
    "expression_parse_unavailable",
    "python_parse_unavailable",
    "nlp_json_text_unresolved",
    "native_python_source_missing",
    "required_send_field_missing",
    "binary_payload_unavailable",
  ],
  "analysisGaps",
  "분석에 필요한 정의가 불완전함",
  "파싱할 수 없는 코드나 누락된 필드·바이너리 내용 때문에 해당 부분을 확인하지 못했습니다.",
  "정의의 형식과 누락된 파일을 확인하고 수정한 정확한 파일로 다시 검사하세요.",
);
describe(
  [
    "code_alias_mutation_unresolved",
    "code_bounded_flow_partial",
    "code_closure_capture_unresolved",
    "code_effects_partially_analyzed",
    "code_language_unresolved",
    "code_logging_and_sensitivity_partially_analyzed",
    "code_logging_semantics_partial",
    "code_loop_carried_state_unverified",
    "code_loop_summary_partial",
    "code_mapping_unsupported",
    "code_object_mutation_unresolved",
    "code_source_binding_unresolved",
    "code_source_observations_only",
    "code_statement_profile_unresolved",
    "code_try_state_unresolved",
    "code_static_data_unverified",
    "javascript_control_flow_partial",
    "javascript_profile_unsupported",
    "javascript_semantics_partially_analyzed",
    "unsupported_code_language",
    "unsupported_log_code_profile",
    "python_wildcard_import_unresolved",
    "python_dynamic_import_unresolved",
    "python_relative_import_binding_unresolved",
    "python_call_argument_limit",
    "python_call_effect_unresolved",
    "python_alias_value_limit",
  ],
  "analysisGaps",
  "코드 흐름의 일부가 미지원",
  "코드의 변경 효과·함수·반복·외부 호출을 끝까지 해석하지 못했습니다. 관측한 입력과 민감 후보는 유지됩니다.",
  "해당 코드의 입력·출력과 부작용을 검토하세요. LLM 설명도 별도 검증 없이 안전 판정으로 사용하지 않습니다.",
);
describe(
  ["python_function_flow_unresolved"],
  "analysisGaps",
  "Python 함수별 실행 문맥 미지원",
  "함수 인자·반환값의 가능한 출처를 합쳐 관찰했습니다. 호출별 값·클로저 셀·데코레이터 효과는 구분하지 않습니다.",
  "호출별 인자와 반환값을 원본 코드에서 확인하세요. 후보에 표시된 경로가 실제로 연결되는지는 별도 검증이 필요합니다.",
);
describe(
  ["python_class_flow_unresolved"],
  "analysisGaps",
  "Python 클래스 실행 흐름 미지원",
  "클래스의 이름 조회·조건부 바인딩·데코레이터 실행 순서를 증명하지 않고 가능한 API와 입력 출처를 보존했습니다.",
  "클래스 내부의 실제 바인딩과 호출 대상을 확인하세요.",
);
describe(
  ["python_deferred_flow_unresolved"],
  "analysisGaps",
  "Python 지연 실행 미지원",
  "제너레이터·비동기 본문에 있는 후보를 소스에서 관찰했습니다. 생성·소비·재개 여부와 순서는 확인하지 않았습니다.",
  "본문이 소비되거나 재개되는 위치와 전달되는 입력을 확인하세요.",
);
describe(
  ["python_control_flow_unresolved"],
  "analysisGaps",
  "Python 실행 순서의 일부가 미지원",
  "재대입·분기·반복의 가능한 쓰기를 합쳐 후보를 보존했습니다. 실행 경로·반복 횟수·문장 순서에 따른 안전성은 증명하지 않습니다.",
  "후보가 있는 분기의 실행 조건과 변수 재대입을 확인하세요.",
);
describe(
  [
    "sql_input_flow_partially_analyzed",
    "sql_parameter_binding_unresolved",
    "sql_parameter_mapping_data_dependent",
    "sql_parse_unsupported",
    "sql_query_structure_unresolved",
    "unsupported_database_operation",
    "database_operation_profile_unsupported",
    "database_mapping_unresolved",
    "database_input_provenance_unresolved",
  ],
  "analysisGaps",
  "SQL 또는 DB 작업의 일부가 미지원",
  "동적으로 구성된 SQL·바인딩·매핑이나 지원하지 않는 DB 작업의 의미를 완전히 확인하지 못했습니다.",
  "쿼리 구조와 값 바인딩을 확인하고 입력이 SQL 구조나 작업 범위를 바꾸지 않는지 검토하세요.",
);
describe(
  [
    "ai_connection_contract_unresolved",
    "ai_context_connection_unresolved",
    "ai_node_semantics_unreviewed",
    "ai_prompt_expression_partial",
    "non_main_connection_semantics_unreviewed",
    "partial_workflow_topology",
    "direct_reference_unconnected",
    "merge_item_alignment_unverified",
    "item_order_unverified",
    "nonstandard_execution_semantics",
    "node_execution_semantics_unresolved",
    "branch_guard_semantics_unresolved",
    "switch_fallback_selector_unresolved",
    "switch_options_unresolved",
    "subworkflow_argument_and_return_flow_unresolved",
    "subworkflow_binding_value_changed",
    "set_literal_key_resolution_unverified",
    "set_binary_json_assignment_unverified",
    "trigger_input_connection_unresolved",
    "service_output_port_unresolved",
  ],
  "analysisGaps",
  "연결·분기·하위 흐름의 일부가 미확인",
  "연결 방향·분기 보호·항목 대응 또는 하위 워크플로 입출력을 완전히 확인하지 못했습니다.",
  "해당 연결과 보호 조건을 검토하고 필요한 하위 워크플로 정의를 함께 제공하세요.",
);
describe(
  [
    "opaque_node_effects",
    "node_transform_unsupported",
    "field_projection_partial",
    "input_provenance_unresolved",
    "payload_provenance_unresolved",
    "recipient_provenance_unresolved",
    "http_destination_provenance_unresolved",
    "http_resource_provenance_unresolved",
    "command_input_flow_partially_analyzed",
    "command_input_origin_unresolved",
    "transport_url_unresolved",
    "object_expression_unsupported",
    "expression_semantics_unsupported",
    "expression_syntax_unsupported",
    "builtin_capability_profile_unreviewed",
    "unsupported_node_version",
    "unsupported_send_operation",
    "message_reply_markup_unverified",
  ],
  "analysisGaps",
  "값이 전달되는 경로의 일부가 미지원",
  "노드 변환·표현식·버전 또는 외부 응답의 의미를 정확히 해석하지 못해 일부 값의 출처가 미확인입니다.",
  "표시된 노드의 실제 설정과 입출력 구조를 검토하세요. 미확인 출처를 신뢰된 값으로 간주하지 않습니다.",
);
describe(
  [
    "collection_cardinality_unverified",
    "code_collection_cardinality_unverified",
    "aggregate_options_unresolved",
    "aggregate_fields_unresolved",
    "aggregate_excluded_unknown_fields",
    "aggregate_mode_unresolved",
    "aggregate_dotted_key_resolution_unverified",
    "aggregate_array_property_unresolved",
    "aggregate_flatten_shape_unverified",
  ],
  "analysisGaps",
  "배열·집계 결과의 일부가 미확인",
  "항목 개수·집계 필드·중첩 배열의 형태를 완전히 확인하지 못했습니다. 알려진 원본 출처와 민감 후보는 유지됩니다.",
  "집계 전후의 필드와 항목 대응을 검토하세요. 미확인 배열 항목을 없거나 안전한 값으로 간주하지 않습니다.",
);
describe(
  [
    "native_tool_unavailable",
    "native_failed",
    "native_timeout",
    "native_cancelled",
    "native_output_limit",
    "native_invalid_report",
    "native_invalid_input",
    "native_model_or_dependency_unavailable",
    "nlp_field_analysis_failed",
    "python_analysis_failed",
    "tool_cross_field_match",
  ],
  "analysisGaps",
  "검사 도구가 일부 작업을 완료하지 못함",
  "도구 실행·모델 준비·시간·응답 오류로 일부 검사가 누락되었습니다.",
  "워커의 도구와 실행 환경을 복구하고 다시 검사하세요. 누락된 검사를 통과로 표시하지 않습니다.",
);
describeExtended(
  [
    "ai_approval_evidence_missing",
    "ai_builtin_tool_permissions_and_results_unverified",
    "ai_code_tool_sandbox_and_effects_unverified",
    "ai_embedding_endpoint_from_credentials_unverified",
    "ai_generated_argument_or_retry_content_unverified",
    "ai_memory_content_and_session_isolation_unverified",
    "ai_memory_context_content_unverified",
    "ai_model_context_sensitivity_unverified",
    "ai_model_selection_and_fallback_unverified",
    "ai_model_transfer_policy_not_configured",
    "ai_output_parser_retry_model_content_unverified",
    "ai_prompt_influence_on_tool_selection_unverified",
    "ai_retrieval_tool_query_and_context_unverified",
    "ai_retrieved_content_and_access_unverified",
    "ai_retrieved_context_content_unverified",
    "ai_runtime_approval_enforcement_unverified",
    "ai_runtime_context_content_unverified",
    "ai_sql_tool_permissions_and_query_effect_unverified",
    "ai_tool_approval_and_access_unverified",
    "ai_tool_arguments_and_result_unverified",
    "ai_tool_or_context_result_unverified",
    "ai_vector_query_and_results_unverified",
    "ai_vector_runtime_operations_unverified",
    "ai_vector_store_endpoint_and_access_unverified",
    "ai_vector_transfer_policy_not_configured",
    "ai_generation_output_unverified",
    "ai_binary_prompt_content_unverified",
    "ai_document_binary_content_unverified",
    "approval_requirement_declared_absent",
    "approval_subject_and_runtime_enforcement_unverified",
    "authentication_credential_reference_missing",
    "automatic_mapping_selection_unverified",
    "binary_body_content_unverified",
    "document_write_controls_unverified",
    "ephemeral_recipient_authorization_unverified",
    "error_catch_and_storage_scope_unverified",
    "execution_cycle_limit_unverified",
    "external_node_package_evidence_missing",
    "idempotency_scope_or_server_contract_unverified",
    "idempotency_server_enforcement_unverified",
    "installed_package_version_and_content_missing",
    "jwt_signing_credentials_unverified",
    "last_response_order_unverified",
    "memory_subject_boundary_unverified",
    "package_advisory_status_unknown",
    "policy_not_provided",
    "policy_rule_missing",
    "redirect_target_authorization_unverified",
    "retry_approval_scope_unresolved",
    "runtime_approval_enforcement_unverified",
    "runtime_transferred_data_sensitivity_unverified",
    "service_response_shape_unverified",
    "synthetic_receipt_not_independently_reexecuted",
    "tool_approval_policy_or_path_unverified",
    "tool_effect_actual_permissions_unverified",
    "transfer_policy_not_configured",
    "trigger_runtime_data_unverified",
    "upstream_authentication_not_independently_verified",
  ],
  "environmentChecks",
  "사용 전 확인할 운영 조건",
  "실제 실행 환경의 권한·승인·보존 정책과 외부 입출력 데이터는 정적 JSON만으로 확정할 수 없습니다.",
  "운영 환경에서 계정 최소 권한, 승인 절차, 허용 대상과 데이터 분류 정책을 확인하세요.",
);
describeExtended(
  ["ai_disabled_node_not_invoked", "nlp_literal_mapping_partial"],
  "scopeNotes",
  "정적 검사 범위 안내",
  "문자열 매핑 한계나 비활성 노드에 대한 정적 검사 범위 안내입니다.",
  "검사 범위 안내와 함께 실제 워크플로 구성을 검토하세요.",
);
describeExtended(
  [
    "code_log_abrupt_completion_limit",
    "code_log_alias_mutation_unresolved",
    "code_log_alias_set_limit",
    "code_log_array_element_limit",
    "code_log_array_length_unresolved",
    "code_log_array_rest_extent_unresolved",
    "code_log_ast_limit",
    "code_log_async_resumption_unresolved",
    "code_log_call_argument_limit",
    "code_log_call_unresolved",
    "code_log_candidate_metadata_widened",
    "code_log_deferred_candidate_limit",
    "code_log_deferred_candidate_summary",
    "code_log_delete_target_unresolved",
    "code_log_dynamic_accessor_unresolved",
    "code_log_dynamic_literal_key_unresolved",
    "code_log_dynamic_property_unresolved",
    "code_log_exception_state_limit",
    "code_log_generator_body_deferred",
    "code_log_generator_resumption_unresolved",
    "code_log_heap_candidate_limit",
    "code_log_heap_candidate_summary",
    "code_log_heap_cycle",
    "code_log_heap_depth_limit",
    "code_log_heap_refresh_limit",
    "code_log_iterator_effect_unresolved",
    "code_log_loop_summary",
    "code_log_object_copy_unresolved",
    "code_log_object_rest_key_unresolved",
    "code_log_prototype_effect_unresolved",
    "code_log_proxy_effect_unresolved",
    "code_log_return_completion_limit",
    "code_log_scope_limit",
    "code_log_serialization_accessor_effect",
    "code_log_serialization_custom_unresolved",
    "code_log_serialization_cycle",
    "code_log_serialization_limit",
    "code_log_serialization_replacer_unresolved",
    "code_log_source_limit",
    "code_log_spread_arity_unresolved",
    "code_log_spread_property_limit",
    "code_log_transfer_limit",
    "code_log_value_shape_limit",
    "code_logging_scope_unresolved",
  ],
  "analysisGaps",
  "Code 흐름·로그 요약 한계 또는 미지원",
  "Code 노드의 힙·반복·동적 속성·직렬화 흐름을 안전한 예산 안에서 요약했거나 일부 구문을 해석하지 못했습니다.",
  "Code 노드의 동적 접근·직렬화 로직과 실제 로그·반환 출력을 직접 검토하세요.",
);
describeExtended(
  [
    "aggregate_duplicate_field_unresolved",
    "aggregate_null_filter_alignment_unverified",
    "ai_binary_prompt_input_missing",
    "ai_context_cycle_unresolved",
    "ai_context_depth_limit",
    "ai_disabled_context_not_invoked",
    "ai_document_analysis_limit",
    "ai_document_binary_input_missing",
    "ai_document_binary_selection_unresolved",
    "ai_document_connection_unresolved",
    "ai_document_metadata_unresolved",
    "ai_document_options_unresolved",
    "ai_document_provenance_unresolved",
    "ai_document_selection_unresolved",
    "ai_document_selector_unresolved",
    "ai_document_splitter_unresolved",
    "ai_embedding_connection_unresolved",
    "ai_evidence_location_limit",
    "ai_example_derived_schema_content_unverified",
    "ai_fallback_selector_unresolved",
    "ai_from_ai_declaration_unresolved",
    "ai_lookup_tool_destination_unresolved",
    "ai_lookup_tool_request_content_unverified",
    "ai_model_request_expression_partial",
    "ai_node_profile_unreviewed",
    "ai_output_parser_retry_selector_unresolved",
    "ai_output_parser_selector_unresolved",
    "ai_parameter_inspection_limit",
    "ai_parser_schema_selector_unresolved",
    "ai_prompt_value_unresolved",
    "ai_required_document_connection_missing",
    "ai_required_embedding_connection_missing",
    "ai_required_fallback_model_missing",
    "ai_required_model_connection_missing",
    "ai_required_output_parser_missing",
    "ai_required_retriever_connection_missing",
    "ai_required_vector_store_connection_missing",
    "ai_subnode_expression_item_binding_unverified",
    "ai_tool_schema_enablement_unresolved",
    "ai_tool_subworkflow_content_and_access_unverified",
    "ai_tool_workflow_source_unresolved",
    "ai_tool_workflow_target_unresolved",
    "ai_vector_profile_unreviewed",
    "ai_vector_query_connection_unresolved",
    "ai_vector_query_input_unresolved",
    "ai_vector_reranker_unreviewed",
    "ai_vector_transfer_policy_unresolved",
    "ai_vector_update_profile_unreviewed",
    "approval_agent_version_unresolved",
    "approval_barrier_profile_unresolved",
    "approval_message_argument_visibility_unresolved",
    "binary_provenance_limit",
    "binary_response_content_unavailable",
    "binary_source_field_unresolved",
    "branch_guard_disjunction",
    "branch_output_unavailable",
    "branch_type_validation_unresolved",
    "candidate_limit",
    "code_collection_index_unverified",
    "code_item_mode_unresolved",
    "command_content_missing",
    "command_profile_unsupported",
    "context_rule_result_limit",
    "credential_node_binding_unresolved",
    "custom_error_output_completion_unresolved",
    "cyclic_dataflow",
    "declared_required_capability_unconfirmed",
    "disabled_node_not_executed",
    "dynamic_certificate_validation_option",
    "effect_argument_activation_unresolved",
    "effect_node_version_unresolved",
    "effect_operation_unresolved",
    "effect_query_operation_unresolved",
    "effect_service_operation_unresolved",
    "error_payload_analysis_limit",
    "error_payload_json_unverified",
    "error_payload_object_unverified",
    "error_payload_provenance_unresolved",
    "error_payload_unavailable",
    "expression_ast_limit",
    "expression_size_limit",
    "file_operation_unsupported",
    "file_operation_version_unsupported",
    "finding_limit",
    "flow_field_limit",
    "http_destination_format_unresolved",
    "http_destination_profile_unsupported",
    "http_destination_unavailable",
    "inline_subworkflow_not_analyzed",
    "input_port_unsupported",
    "item_lineage_unresolved",
    "javascript_ast_limit",
    "javascript_parse_unavailable",
    "javascript_shell_option_unresolved",
    "javascript_source_missing",
    "javascript_source_unavailable",
    "json_parse_content_unresolved",
    "json_parse_shape_unverified",
    "last_response_source_unresolved",
    "merge_branch_mode_unsupported",
    "merge_input_selection_unresolved",
    "merge_match_cardinality_unresolved",
    "merge_matching_semantics_unresolved",
    "merge_mode_unsupported",
    "merge_output_unresolved",
    "merge_suffix_fields_unresolved",
    "model_code_argument_effects_partial",
    "model_json_data_limit",
    "model_json_data_parse_unverified",
    "model_json_data_structure_unverified",
    "native_cancelled",
    "native_invalid_input",
    "native_tool_unavailable",
    "nlp_field_role_unresolved",
    "node_missing",
    "origin_projection_unresolved",
    "package_node_binding_unresolved",
    "parameter_value_analysis_limit",
    "provider_error_payload_shape_unresolved",
    "query_language_context_unresolved",
    "query_language_endpoint_unresolved",
    "query_language_field_limit",
    "query_language_json_mapping_unresolved",
    "query_language_node_version_unresolved",
    "query_language_parameter_name_unresolved",
    "query_language_provenance_unresolved",
    "query_language_query_activation_unresolved",
    "query_unavailable",
    "record_match_selection_unverified",
    "request_body_field_unavailable",
    "request_body_method_unresolved",
    "request_body_mode_unresolved",
    "request_body_shape_unresolved",
    "request_body_toggle_unresolved",
    "request_url_invalid",
    "request_url_unavailable",
    "resource_mapping_schema_unresolved",
    "response_headers_limit",
    "response_headers_shape_unresolved",
    "response_mode_unresolved",
    "response_projection_unresolved",
    "retry_effect_operation_unresolved",
    "retry_settings_unresolved",
    "set_assignment_type_unresolved",
    "set_assignments_unresolved",
    "set_dynamic_field_unresolved",
    "set_exclusion_whole_object_partial",
    "set_include_fields_unresolved",
    "set_include_unresolved",
    "set_mode_unsupported",
    "set_nested_overwrite_unresolved",
    "set_options_unresolved",
    "set_raw_json_unavailable",
    "sheets_append_output_mode_unverified",
    "source_annotation_conflict",
    "source_annotation_limit",
    "sql_dynamic_expression_unresolved",
    "sql_identifier_value_binding_not_equivalent",
    "sql_lexical_boundary_unresolved",
    "sql_native_parameter_mapping_unverified",
    "sql_parameter_expression_unresolved",
    "sql_quoted_parameter_mapping_unverified",
    "sql_string_escape_context_unverified",
    "string_split_cardinality_unverified",
    "subworkflow_argument_context_unresolved",
    "subworkflow_argument_summary_limit",
    "subworkflow_binding_limit",
    "subworkflow_content_not_provided",
    "subworkflow_cycle_unresolved",
    "subworkflow_definition_unresolved",
    "subworkflow_self_reentry_static_only",
    "subworkflow_self_reentry_unverified",
    "subworkflow_self_trigger_missing",
    "node_parameter_reference_unresolved",
    "subworkflow_item_mode_unresolved",
    "subworkflow_return_unresolved",
    "subworkflow_terminal_semantics_unresolved",
    "subworkflow_trigger_contract_unresolved",
    "subworkflow_trigger_schema_unresolved",
    "subworkflow_type_conversion_unresolved",
    "switch_expression_mode_unresolved",
    "switch_rules_unavailable",
    "synthetic_receipt_input_mismatch",
    "tool_argument_provenance_unresolved",
    "tool_call_context_unresolved",
    "tool_invalid_report",
    "tool_unavailable",
    "transformed_field_projection_unresolved",
    "unsafe_field_reference",
    "unsupported_authentication_mode",
    "unsupported_code_profile",
    "unsupported_error_output_mode",
    "unsupported_error_output_profile",
    "unsupported_expression",
    "unsupported_message_format",
    "unsupported_request_scheme",
    "unsupported_response_body_shape",
    "unsupported_response_mode",
    "unsupported_ssh_operation",
    "unsupported_ssh_resource",
    "unsupported_transport_options",
    "unsupported_transport_url",
    "upstream_authentication_node_binding_unresolved",
    "webhook_output_unresolved",
    "webhook_raw_body_shape_unresolved",
    "workflow_tool_child_output_unresolved",
    "workflow_tool_influence_limit",
    "workflow_tool_model_argument_unverified",
    "workflow_tool_response_possible_influence",
    "workflow_tool_result_representation_unresolved",
    "workflow_tool_schema_enablement_unresolved",
    "runtime_package_version_conflict",
    "runtime_version_invalid",
  ],
  "analysisGaps",
  "추가 분석이 필요한 세부 조건",
  "세부 노드 설정·분기·바인딩·질의·AI 연결·변환이나 검사 도구 상태를 정적으로 완전히 확정하지 못했습니다.",
  "표시된 노드의 실제 설정, 연결과 입출력 구조를 직접 확인하세요.",
);
const unknownDiagnostic: DiagnosticDescription = {
  group: "analysisGaps",
  title: "추가 분석이 필요한 항목",
  explanation:
    "현재 설명 사전에 없는 분석 한계가 보고되었습니다. 원본 결과의 근거 식별자로 확인할 수 있습니다.",
  action:
    "원본 검사 결과의 해당 근거를 검토하세요. 미등록 사유를 무시하거나 단순 환경 안내로 바꾸지 않습니다.",
};

const safeKeys = new Set([
  "nodes",
  "parameters",
  "credentials",
  "settings",
  "connections",
  "pinData",
  "notes",
  "authentication",
  "httpMethod",
  "responseMode",
  "responseData",
  "responseBody",
  "respondWith",
  "options",
  "conditions",
  "combinator",
  "leftValue",
  "rightValue",
  "operator",
  "type",
  "operation",
  "resource",
  "query",
  "queryReplacement",
  "url",
  "method",
  "headerParameters",
  "headers",
  "headersJson",
  "jsonHeaders",
  "bodyParameters",
  "body",
  "jsonBody",
  "queryParameters",
  "allowUnauthorizedCerts",
  "ignoreResponseCode",
  "redirect",
  "redirects",
  "followRedirects",
  "maxRedirects",
  "proxy",
  "timeout",
  "rejectUnauthorized",
  "ssl",
  "tls",
  "command",
  "jsCode",
  "pythonCode",
  "functionCode",
  "language",
  "mode",
  "source",
  "workflowId",
  "workflowJson",
  "workflowInputs",
  "fileSelector",
  "filePath",
  "fileName",
  "fromEmail",
  "toEmail",
  "toRecipients",
  "subject",
  "text",
  "html",
  "channel",
  "channelId",
  "chatId",
  "message",
  "value",
  "values",
  "assignments",
  "name",
  "path",
]);
function displayLocation(location: StaticLocation): StaticLocation {
  const parts = location.pointer.split("/").slice(1);
  const safe: string[] = [];
  for (const part of parts) {
    if (!safeKeys.has(part) && !/^(0|[1-9][0-9]{0,5})$/.test(part)) break;
    safe.push(part);
  }
  return {
    nodeKey: location.nodeKey,
    pointer: safe.length ? `/${safe.join("/")}` : "",
  };
}
const referenceSchema = z.strictObject({
  analysisKey: hash.nullable(),
  inputSha256: hash,
  kind: z.enum(["finding", "diagnostic", "file", "subworkflow"]),
  id: hash,
});
const findingCardSchema = z.strictObject({
  id: hash,
  reference: referenceSchema,
  location: staticLocationSchema,
  category: z.enum(categories),
  severity: z.enum(["info", "low", "medium", "high"]),
  claim: z.enum(["configuration", "candidate", "supported_path"]),
  title: text,
  explanation: text,
  action: text,
  evidence: z
    .array(
      z.strictObject({ location: staticLocationSchema, explanation: text }),
    )
    .min(1)
    .max(32),
  omittedEvidence: count,
  remediation: z
    .array(
      z.strictObject({
        id: hash,
        automatic: z.boolean(),
        label: text,
        conditions: z.array(text).min(1).max(4),
        requiresRecheck: z.literal(true),
        behaviorPreserved: z.literal("not_verified"),
      }),
    )
    .max(16),
  omittedRemediation: count,
});
const diagnosticCardSchema = z.strictObject({
  id: hash,
  reference: referenceSchema,
  location: staticLocationSchema,
  code: z.string().regex(/^[a-z][a-z0-9_]{0,79}$/),
  title: text,
  explanation: text,
  action: text,
});
const functionsSchema = z.strictObject({
  analysisKey: hash,
  inputSha256: hash,
  depth: count,
  summaryAvailable: z.boolean(),
  nodeCount: count,
  activeNodeCount: count,
  declaredCapabilities: z.array(text).max(24),
  explanation: text,
  businessPurpose: z.literal("not_verified"),
  policyDecision: z.enum(["allow", "review", "block", "inconclusive"]),
  publicationStatus: z.enum([
    "eligible_for_service_review",
    "hold",
    "rejected",
  ]),
});
const countsSchema = z.strictObject({
  findings: count,
  observations: count,
  analysisGaps: count,
  environmentChecks: count,
  scopeNotes: count,
});
export const serviceReportSchema = z
  .strictObject({
    serviceReportVersion: z.enum(["1.0.0", "1.1.0"]),
    inputSha256: hash,
    engineVersion: z.string().regex(/^\d+\.\d+\.\d+$/),
    assessmentStatus: z.enum(["analyzed", "partial", "unsupported", "error"]),
    executionStatus: z.enum(["completed", "completed_with_errors", "failed"]),
    analysisStatus: z.enum(["complete", "review_required", "failed"]),
    staticCoverageStatus: z.enum([
      "within_supported_profile",
      "gaps_present",
      "not_evaluated",
    ]),
    workflowExecution: z.literal("not_run"),
    decision: z.enum(["allow", "review", "block", "inconclusive"]),
    publication: z.literal("requires_service_authorization"),
    vulnerabilityCount: z.literal("not_established"),
    serviceScope: z
      .strictObject({
        profile: z.literal("initial_static_v1"),
        environmentInput: z.literal("not_requested"),
        environmentNotices: z.literal("usage_precautions"),
        piiScope: z.literal("existing_detectors_context_completeness_excluded"),
        workflowExecution: z.literal("not_run"),
        usageNoticeCount: count,
        excludedScopeNoticeCount: count,
        highRiskFindingCount: count,
        sinkReachableGapCount: count.optional(),
        isolatedGapCount: count.optional(),
        securityReviewRequired: z.boolean(),
      })
      .optional(),
    headline: text,
    explanation: text,
    functions: z.array(functionsSchema).max(9),
    findings: z.array(findingCardSchema).max(serviceReportLimits.itemsPerGroup),
    observations: z
      .array(findingCardSchema)
      .max(serviceReportLimits.itemsPerGroup),
    analysisGaps: z
      .array(diagnosticCardSchema)
      .max(serviceReportLimits.itemsPerGroup),
    environmentChecks: z
      .array(diagnosticCardSchema)
      .max(serviceReportLimits.itemsPerGroup),
    scopeNotes: z
      .array(diagnosticCardSchema)
      .max(serviceReportLimits.itemsPerGroup),
    counts: countsSchema,
    omitted: countsSchema,
    truncated: z.boolean(),
  })
  .refine(
    (report) => {
      if (Buffer.byteLength(JSON.stringify(report)) > serviceReportLimits.bytes)
        return false;
      if (
        !groups.every(
          (group) =>
            report.counts[group] ===
            report[group].length + report.omitted[group],
        )
      )
        return false;
      if (
        report.truncated !== groups.some((group) => report.omitted[group] > 0)
      )
        return false;
      if (
        report.findings.some((item) => item.severity === "info") ||
        report.observations.some((item) => item.severity !== "info")
      )
        return false;
      if (
        report.analysisStatus !==
        (report.assessmentStatus === "error"
          ? "failed"
          : (
                report.serviceReportVersion === "1.1.0"
                  ? report.counts.analysisGaps === 0 &&
                    report.executionStatus === "completed"
                  : report.assessmentStatus === "analyzed"
              )
            ? "complete"
            : "review_required")
      )
        return false;
      if (report.serviceReportVersion === "1.1.0") {
        const scope = report.serviceScope;
        if (
          !scope ||
          scope.usageNoticeCount !== report.counts.environmentChecks ||
          scope.excludedScopeNoticeCount !== report.counts.scopeNotes ||
          scope.highRiskFindingCount <
            report.findings.filter((item) => item.severity === "high").length ||
          scope.highRiskFindingCount > report.counts.findings ||
          scope.securityReviewRequired !==
            (report.executionStatus !== "completed" ||
              report.counts.analysisGaps > 0 ||
              scope.highRiskFindingCount > 0 ||
              ["block", "review"].includes(report.decision)) ||
          (report.engineVersion === "0.9.0"
            ? scope.sinkReachableGapCount !== undefined ||
              scope.isolatedGapCount !== undefined
            : scope.sinkReachableGapCount === undefined ||
              scope.isolatedGapCount === undefined ||
              scope.sinkReachableGapCount + scope.isolatedGapCount !==
                report.counts.analysisGaps)
        )
          return false;
      } else if (report.serviceScope !== undefined) return false;
      if (
        report.staticCoverageStatus !==
        (report.assessmentStatus === "error"
          ? "not_evaluated"
          : report.counts.analysisGaps
            ? "gaps_present"
            : "within_supported_profile")
      )
        return false;
      if (
        (report.assessmentStatus === "error") !==
        (report.executionStatus === "failed")
      )
        return false;
      if (
        report.assessmentStatus === "error"
          ? report.functions.length !== 0
          : report.functions[0]?.inputSha256 !== report.inputSha256
      )
        return false;
      const files = new Map(
        report.functions.map((file) => [file.analysisKey, file.inputSha256]),
      );
      if (files.size !== report.functions.length) return false;
      if (
        groups.some((group) =>
          report[group].some(({ reference }) =>
            reference.analysisKey === null
              ? report.assessmentStatus !== "error" ||
                reference.inputSha256 !== report.inputSha256
              : files.get(reference.analysisKey) !== reference.inputSha256,
          ),
        )
      )
        return false;
      if (
        report.assessmentStatus === "analyzed" &&
        (report.executionStatus !== "completed" ||
          report.counts.analysisGaps > 0)
      )
        return false;
      return groups.every(
        (group) =>
          new Set(report[group].map((item) => item.id)).size ===
          report[group].length,
      );
    },
    { message: "Inconsistent service report" },
  );
export type ServiceReport = z.infer<typeof serviceReportSchema>;
const digest = (parts: unknown[]) =>
  createHash("sha256").update(JSON.stringify(parts)).digest("hex");
const emptyCounts = () => ({
  findings: 0,
  observations: 0,
  analysisGaps: 0,
  environmentChecks: 0,
  scopeNotes: 0,
});

const evidenceDescriptions: Record<string, string> = {
  tls_certificate_validation_disabled: "인증서 검증을 끄는 설정이 있습니다.",
  plaintext_http_url: "암호화되지 않은 HTTP 주소가 설정되어 있습니다.",
  url_contains_authentication_material:
    "URL에 인증정보를 포함한 설정이 있습니다.",
  webhook_authentication_none: "Webhook 인증이 없음으로 설정되어 있습니다.",
  webhook_authentication_default_none:
    "Webhook 인증이 생략되어 기본 인증 없음 설정을 사용합니다.",
  webhook_authentication_configured:
    "Webhook에 인증 방식이 선언되어 있습니다. 실제 집행은 별도 확인 대상입니다.",
  dynamic_sql_text: "SQL 문자열에 동적인 값이 포함되어 있습니다.",
  nlp_person_candidate: "지원하는 문맥 모델에서 사람 이름 후보를 찾았습니다.",
  nlp_location_candidate: "지원하는 문맥 모델에서 위치·주소 후보를 찾았습니다.",
  nlp_email_candidate: "이메일 형식의 개인정보 후보를 찾았습니다.",
  nlp_phone_candidate: "전화번호 형식의 개인정보 후보를 찾았습니다.",
  nlp_payment_card_candidate: "결제 카드 형식의 개인정보 후보를 찾았습니다.",
  nlp_ip_address_candidate: "IP 주소 형식의 데이터 후보를 찾았습니다.",
};
const assessment11EvidenceDescriptions: Record<string, string> = {
  ai_generated_destination_effect:
    "모델 생성값이 요청 목적지에 영향을 줄 수 있습니다. 실제 호출과 접근 권한은 확인하지 않았습니다.",
  ai_generated_payload_effect:
    "모델 생성값이 전송 데이터에 연결됩니다. 자료형 선언은 내용 검증이나 업무 승인을 뜻하지 않습니다.",
  ai_generated_query_effect:
    "모델 생성값이 쿼리 인자에 연결됩니다. 고정 쿼리 구조와 값 바인딩을 확인하세요.",
  ai_generated_resource_effect:
    "모델 생성값이 작업 대상 선택에 영향을 줄 수 있습니다.",
  ai_workflow_argument_effect:
    "워크플로의 값이 이 도구의 인자로 연결되는 정적 경로입니다.",
  ai_code_tool_generated_data_argument:
    "Code 도구는 모델이 만든 인자를 받을 수 있습니다. 생성된 인자와 설정된 소스 코드를 구분해야 합니다.",
  tool_approval_configured_for_original_arguments:
    "검토한 승인 장벽은 연결된 도구의 원래 인자에 적용되도록 구성되어 있습니다. 실제 승인자와 실행 강제는 미확인입니다.",
  required_tool_approval_path_bypass_candidate:
    "제공된 정책은 승인을 요구하지만, 이 호출 경로에서 해당 도구·인자에 적용되는 지원된 승인 구성을 확인하지 못했습니다.",
  tool_retry_requires_new_approval_candidate:
    "선언한 정책은 매 시도 승인을 요구합니다. 재시도가 새 승인 없이 수행될 수 있는지 확인하세요.",
  declared_excess_capability_candidate:
    "제공한 권한 선언에 필요한 범위 밖의 권한이 있습니다. 실제 부여 권한은 별도 검증 대상입니다.",
  retry_non_idempotent_effect_candidate:
    "외부 변경 후 응답이 실패하면 재시도로 같은 변경이 반복될 가능성이 있습니다. 중복 실행을 관측한 결과는 아닙니다.",
  retry_idempotency_key_may_change_candidate:
    "재시도·재진입에서 중복 방지 키가 바뀔 가능성을 확인해야 합니다.",
  idempotency_constant_key_collision_candidate:
    "고정된 중복 방지 키를 서로 다른 사용자·작업이 공유할 수 있습니다. 키의 적용 범위를 확인하세요.",
  idempotency_scope_and_key_declared:
    "키와 사용자·목적지·작업 범위가 선언되었습니다. 서버가 중복을 막는다는 검증은 아닙니다.",
  repeated_external_effect_path_candidate:
    "반복 경로에 외부 변경 작업이 있습니다. 반복 횟수와 비용·중복 영향을 확인하세요.",
  secret_candidate_in_custom_error:
    "명시적 throw의 값에 비밀정보 후보의 출처가 포함됩니다. catch·저장·전송 범위는 미확인입니다.",
  personal_candidate_in_custom_error:
    "명시적 throw의 값에 개인정보 후보의 출처가 포함됩니다. 실제 오류 전송을 확인한 결과는 아닙니다.",
  whole_input_in_custom_error:
    "명시적 throw에 입력 객체 전체가 포함될 수 있습니다. 처리·저장 범위를 확인하세요.",
  memory_cross_subject_key_candidate:
    "고정 session 키가 사용자 사이에 공유될 수 있습니다. 실제 타인 데이터 접근은 확인하지 않았습니다.",
  shared_memory_policy_declared:
    "공유 메모리 사용을 허용한다는 정책 선언이 있습니다. 실제 사용자 경계는 별도 확인 대상입니다.",
  query_language_input_candidate:
    "Google Visualization tq 쿼리에 동적인 값이 포함됩니다. 쿼리 구조와 허용 입력을 확인하세요. DB SQL 실행이나 공격 성공을 확인한 결과는 아닙니다.",
  query_url_encoding_is_not_protection:
    "URL 인코딩은 전달 형식이며 쿼리 문법에 대한 방어가 아닙니다.",
  transfer_first_item_scope:
    "선택한 첫 item의 범위입니다. 모든 item이 전달된다는 뜻은 아닙니다.",
  transfer_all_item_scope:
    "입력 item 전체를 선택한 범위입니다. 실제 item 수와 실행은 미확인입니다.",
  transfer_current_item_scope:
    "현재 item에 대한 범위입니다. 다른 item에 같은 조건이 적용된다는 뜻은 아닙니다.",
  transfer_paired_item_scope:
    "연결된 paired item의 범위입니다. 실제 실행에서의 연결은 별도 확인 대상입니다.",
  transfer_index_item_scope:
    "명시한 index의 item을 선택한 범위입니다. 전체 item을 의미하지 않습니다.",
  credential_placeholder_configured:
    "실제 비밀값이 아닌 설정 예시 자리표시자가 입력되어 있습니다. 서비스 사용 전 실제 자격 증명 참조로 교체하세요.",
  upstream_guard_blocks_normal_path:
    "앞선 Code 노드의 차단 조건에서 정상 실행 경로가 throw로 중단됩니다. 설정 변경이나 예외 계속 처리 여부를 함께 확인하세요.",
  python_sql_execution_call:
    "Python 코드에서 DB API SQL 실행 메서드를 호출합니다. 쿼리 구조와 권한 분리를 확인하세요.",
  python_dynamic_sql_call:
    "Python SQL 실행에 정적 문자열 상수가 아닌 동적 표현식이 전달됩니다. 매개변수 바인딩 여부를 확인하세요.",
  python_external_input_sql_call:
    "Python SQL 실행 인자에 모델·외부 입력 출처가 연결됩니다. 매개변수 바인딩이나 쿼리 제한을 확인하세요.",
  python_external_input_reference:
    "미지원 Python 구문이 있는 코드에서 모델·외부 입력 참조를 확인했습니다. 특정 호출로의 전달이나 실행을 확인한 결과는 아닙니다.",
  command_unpinned_remote_source_build_candidate:
    "원격 저장소 복제 뒤 커밋 해시 고정이나 무결성 검증 없이 빌드·설치 명령을 수행합니다. 공급망 변경 위험 검토 대상입니다.",
  command_remote_script_execution_candidate:
    "원격에서 내려받은 스크립트를 셸이나 인터프리터로 직접 실행합니다. 출처·무결성 검증과 대안을 확인하세요.",
  human_approval_wait_declared:
    "외부 진행 전 사람 승인 응답을 기다리는 sendAndWait 단계가 선언되어 있습니다. 실제 승인자와 링크 검증은 별도 확인 대상입니다.",
  human_input_wait_declared:
    "외부 진행 전 사람 입력 응답을 기다리는 wait 단계가 선언되어 있습니다.",
  approval_gate_branch_declared:
    "선언된 sendAndWait 승인 결과(data.approved===true) 분기 아래에만 이 작업이 연결되어 있습니다. 운영 승인 주체·링크 보안은 별도 확인 대상입니다.",
  subworkflow_self_reentry_declared:
    "같은 파일의 Execute Workflow Trigger로 재진입하도록 자기 자신을 호출하는 설정이 선언되어 있습니다.",
  subworkflow_trigger_capability:
    "하위 워크플로 호출 진입점으로 동작하는 트리거 노드입니다.",
};
const currentEvidenceDescriptions: Record<string, string> = {
  secret_candidate_transferred:
    "키·비밀번호 등 비밀정보 후보가 전송·출력되는 경로입니다.",
  personal_data_candidate_transferred:
    "개인정보 후보가 전송·출력되는 경로입니다.",
  whole_object_transferred:
    "선택한 필드만이 아니라 객체 전체를 전송·출력하는 경로입니다.",
  trusted_policy_transfer_disallowed:
    "검사에 제공된 정책에서 허용하지 않은 목적지 또는 데이터 종류가 포함됩니다.",
  javascript_external_evaluation_input:
    "외부 입력이 JavaScript 동적 실행 함수에 전달되는 후보 경로입니다.",
  javascript_dynamic_evaluation_capability:
    "JavaScript를 동적으로 실행하는 함수 호출이 있습니다.",
  javascript_dynamic_network_input:
    "외부 입력이 코드의 HTTP·네트워크 호출 인자에 전달되는 후보 경로입니다.",
  javascript_shell_input_candidate:
    "외부 입력이 셸 명령 문자열이나 셸 실행 옵션에 영향을 줄 수 있습니다.",
  console_output_call_candidate: "코드에서 콘솔 출력 함수로 값을 전달합니다.",
  secret_candidate_in_error_payload:
    "오류 메시지나 오류 객체에 비밀정보 후보가 포함됩니다. 저장·열람 범위를 확인해야 합니다.",
  personal_data_candidate_in_error_payload:
    "오류 메시지나 오류 객체에 개인정보 후보가 포함됩니다.",
  whole_input_in_error_payload:
    "오류 출력에 입력 객체 전체가 포함될 수 있습니다.",
  ai_prompt_to_model_secret_candidate:
    "비밀정보 후보가 AI 모델의 입력 문맥에 포함되는 경로입니다.",
  ai_prompt_to_model_pii_candidate:
    "개인정보 후보가 AI 모델의 입력 문맥에 포함되는 경로입니다.",
  ai_document_to_embedding_secret_candidate:
    "문서 본문의 비밀정보 후보가 임베딩 모델에 전달되는 경로입니다.",
  ai_document_to_embedding_pii_candidate:
    "문서 본문의 개인정보 후보가 임베딩 모델에 전달되는 경로입니다.",
  ai_document_to_vector_store_secret_candidate:
    "문서 본문 또는 메타데이터의 비밀정보 후보가 벡터 저장소로 전달되는 경로입니다.",
  ai_document_to_vector_store_pii_candidate:
    "문서 본문 또는 메타데이터의 개인정보 후보가 벡터 저장소로 전달되는 경로입니다.",
  ai_query_to_embedding_secret_candidate:
    "검색 질의의 비밀정보 후보가 임베딩 모델에 전달되는 경로입니다.",
  ai_query_to_embedding_pii_candidate:
    "검색 질의의 개인정보 후보가 임베딩 모델에 전달되는 경로입니다.",
  ai_query_to_vector_store_secret_candidate:
    "검색 질의의 비밀정보 후보가 벡터 저장소로 전달되는 경로입니다.",
  ai_query_to_vector_store_pii_candidate:
    "검색 질의의 개인정보 후보가 벡터 저장소로 전달되는 경로입니다.",
};
const remediationNames: Record<string, string> = {
  enable_tls_verification: "인증서 검증 켜기",
  bind_postgres_lookup_value: "Postgres 조회 값을 매개변수로 바인딩하기",
  bind_postgres_lookup_values:
    "Postgres 조회의 입력값을 쿼리 매개변수로 분리하기",
  rotate_exposed_secret: "노출된 키 교체와 참조 사용",
  minimize_personal_data: "개인정보 최소화",
  configure_request_authentication: "요청 인증 구성",
  restrict_egress_destination: "전송 대상과 데이터 제한",
  constrain_request_origin: "요청 origin 제한",
  review_sql_binding: "SQL 값 바인딩 검토",
  remove_dynamic_command: "외부 입력 명령 결합 제거",
  review_transport_configuration: "통신 설정 검토",
  minimize_output_data: "응답·로그 데이터 최소화",
  review_dependency_and_permissions: "의존성과 권한 검토",
};
const capabilityNames: Record<string, string> = {
  webhook: "웹 요청으로 시작",
  schedule: "일정에 따라 시작",
  manual: "수동 시작",
  email: "이메일 읽기·전송 기능",
  http: "외부 HTTP 요청 기능",
  database: "DB 조회·변경 기능",
  condition: "조건 분기",
  mapping: "데이터 변환",
  merge: "데이터 병합",
  code: "코드 처리 기능",
  command: "시스템 명령 기능",
  ssh: "원격 SSH 기능",
  file: "파일 접근 기능",
  message: "메시지 처리 기능",
  document: "문서·시트 처리 기능",
  ai: "AI 모델·도구 기능",
  subworkflow: "하위 워크플로 기능",
  response: "요청에 응답",
  note: "메모",
  unknown: "미확인 노드 기능",
};
function findingCard(
  file: FileAssessment,
  finding: Finding,
  scoped: boolean,
  relatedFindingIds: readonly string[] = [finding.id],
  assessment11 = false,
): z.infer<typeof findingCardSchema> {
  const categoryName =
    finding.ruleId === "N8N_TOOL_EFFECT_ARGUMENTS"
      ? "AI 도구 인자·승인"
      : finding.ruleId === "N8N_EXECUTION_EFFECT_PATHS"
        ? "오류·재시도·반복"
        : finding.ruleId === "GOOGLE_VISUALIZATION_QUERY"
          ? "Google Visualization 쿼리"
          : categoryNames[finding.category];
  const observation = finding.severity === "info";
  const plans = observation
    ? []
    : file.remediation.filter((plan) =>
        plan.findingIds.some((id) => relatedFindingIds.includes(id)),
      );
  const explanation = observation
    ? `${categoryName} 관련 설정·기능을 관찰했습니다. 이 기록 자체는 취약점 판정이 아닙니다.`
    : finding.claim === "supported_path"
      ? `${categoryName}에 영향을 주는 입력 경로를 지원하는 정적 분석 범위에서 확인했습니다. 실제 실행·악용 여부는 검증하지 않았습니다.`
      : finding.claim === "configuration"
        ? `${categoryName}에서 검토가 필요한 설정을 확인했습니다. 실제 운영의 영향은 사용 조건과 함께 확인해야 합니다.`
        : `${categoryName}의 위험 후보를 찾았습니다. 실제 값과 사용 조건을 확인하기 전에는 확정된 취약점으로 계산하지 않습니다.`;
  return {
    id: digest([file.analysisKey, "finding", finding.id]),
    reference: {
      analysisKey: file.analysisKey,
      inputSha256: file.inputSha256,
      kind: "finding",
      id: finding.id,
    },
    location: displayLocation(finding.location),
    category: finding.category,
    severity: finding.severity,
    claim: finding.claim,
    title: `${categoryName} ${observation ? "관찰" : "검토"}`,
    explanation,
    action: observation
      ? "업무에 필요한 기능인지 확인하고 관련 위험 후보와 사용 조건을 함께 확인하세요."
      : finding.ruleId.startsWith("N8N_TOOL_EFFECT") ||
          finding.ruleId === "N8N_EXECUTION_EFFECT_PATHS"
        ? "해당 작업의 인자·승인 정책과 오류·재시도 범위를 확인하고 필요한 운영 근거를 연결하세요."
        : finding.ruleId === "GOOGLE_VISUALIZATION_QUERY"
          ? "쿼리 구조를 고정하고 허용된 값만 해당 문법에 맞게 사용하세요."
          : actions[finding.category],
    evidence: finding.evidence.slice(0, 32).map((item) => ({
      location: displayLocation(item.location),
      explanation:
        (item.code === "python_external_input_sql_call" &&
        finding.assumptions.includes("python_flow_alternatives_uncorrelated")
          ? "Python SQL 실행 인자에 모델·외부 입력 출처가 연결될 가능성이 있습니다. 지원하지 않는 호출·분기 관계가 있어 실제 연결 여부와 매개변수 바인딩을 확인해야 합니다."
          : undefined) ??
        (assessment11
          ? assessment11EvidenceDescriptions[item.code]
          : undefined) ??
        (scoped ? currentEvidenceDescriptions[item.code] : undefined) ??
        evidenceDescriptions[item.code] ??
        `${categoryName} 검사기가 이 위치를 근거로 기록했습니다. 원본 결과의 근거 식별자로 세부 코드를 확인할 수 있습니다.`,
    })),
    omittedEvidence: Math.max(0, finding.evidence.length - 32),
    remediation: plans.slice(0, 16).map((plan) => ({
      id: plan.id,
      automatic: plan.automatic,
      label: remediationNames[plan.kind] ?? "수정 계획 검토",
      conditions: [
        "계획에 기록된 원본 파일 해시와 현재 파일이 일치해야 합니다.",
        plan.automatic
          ? "해당 노드의 버전·설정·표현식이 수정기가 지원하는 조건을 만족해야 합니다. 적용 시 다시 검증합니다."
          : "사람이 실제 사용 조건을 확인한 뒤 수정해야 합니다.",
        "수정본을 새 파일로 재검사하고 정상 업무 기능은 별도로 확인해야 합니다.",
      ],
      requiresRecheck: true,
      behaviorPreserved: "not_verified",
    })),
    omittedRemediation: Math.max(0, plans.length - 16),
  };
}

function computeSinkReachableNodes(
  file: FileAssessment,
  subworkflows: readonly {
    parentAnalysisKey: string;
    status: string;
    caller: StaticLocation;
  }[],
  disabledUnion = false,
): Set<string> | "all" {
  const summary = file.functionSummary;
  if (!summary || file.base.status === "error") return "all";
  const allRules = [...file.base.rules, ...file.extensionRules];
  if (
    allRules.some((rule) =>
      rule.diagnostics.some(
        (diag) => diag.code === "direct_reference_unconnected",
      ),
    )
  )
    return "all";
  const allNodes = new Map(summary.nodes.map((node) => [node.nodeKey, node]));
  const active = disabledUnion
    ? allNodes
    : new Map(
        summary.nodes
          .filter((node) => !node.disabled)
          .map((node) => [node.nodeKey, node]),
      );
  const forward = new Map<string, string[]>();
  const reverse = new Map<string, string[]>();
  for (const edge of summary.edges) {
    const fromNode = allNodes.get(edge.from);
    const toNode = allNodes.get(edge.to);
    if (!fromNode || !toNode) continue;
    if (!disabledUnion) {
      if (edge.channel === "main") {
        // Disabled nodes pass through their first main input in n8n.
        if (toNode.disabled && edge.input !== 0) continue;
        if (fromNode.disabled && edge.output !== 0) continue;
      } else if (fromNode.disabled || toNode.disabled) {
        continue;
      }
    }
    const fwd = forward.get(edge.from) ?? [];
    fwd.push(edge.to);
    forward.set(edge.from, fwd);
    const rev = reverse.get(edge.to) ?? [];
    rev.push(edge.from);
    reverse.set(edge.to, rev);
  }
  const reachable = new Set<string>();
  const sinkRoles = new Set(["write", "send", "execute", "respond", "unknown"]);
  const forwardSeen = new Set<string>();
  const forwardQueue: string[] = [];
  for (const node of active.values()) {
    if (node.roles.some((role) => sinkRoles.has(role)))
      reachable.add(node.nodeKey);
    // Triggers that return their downstream chain's output (`lastNode` webhook,
    // default `chatTrigger`, or child `executeWorkflowTrigger`) make downstream
    // nodes reachable to an external/parent caller.
    if (
      (node.roles.includes("trigger") && node.roles.includes("respond")) ||
      (node.kind === "subworkflow" && node.roles.includes("trigger"))
    ) {
      reachable.add(node.nodeKey);
      if (!forwardSeen.has(node.nodeKey)) {
        forwardSeen.add(node.nodeKey);
        forwardQueue.push(node.nodeKey);
      }
    }
  }
  while (forwardQueue.length > 0) {
    const current = forwardQueue.pop()!;
    for (const downstream of forward.get(current) ?? []) {
      reachable.add(downstream);
      if (!forwardSeen.has(downstream)) {
        forwardSeen.add(downstream);
        forwardQueue.push(downstream);
      }
    }
  }
  for (const link of subworkflows) {
    if (
      link.parentAnalysisKey === file.analysisKey &&
      (disabledUnion || link.status !== "disabled") &&
      link.caller.nodeKey !== null &&
      active.has(link.caller.nodeKey)
    )
      reachable.add(link.caller.nodeKey);
  }
  const queue = [...reachable];
  while (queue.length > 0) {
    const current = queue.pop()!;
    for (const upstream of reverse.get(current) ?? []) {
      if (!reachable.has(upstream)) {
        reachable.add(upstream);
        queue.push(upstream);
      }
    }
  }
  return reachable;
}

const legacyServiceReportVersions = new Set([
  "0.3.0",
  "0.4.0",
  "0.5.0",
  "0.6.0",
  "0.7.0",
  "0.8.0",
]);

export type ServiceReportRenderingProfile = "original" | "precision";

/** Engines whose diagnostics use the current cause and disposition profile. */
export function currentDiagnosticEngine(engineVersion: string): boolean {
  return ["0.12.3", "0.12.4"].includes(engineVersion);
}

/** Two historical builds used 0.12.1; both exact presentations remain readable. */
export function serviceReportRenderingProfiles(
  report: AssessmentReport,
): readonly ServiceReportRenderingProfile[] {
  if (report.engineVersion === "0.12.1") return ["original", "precision"];
  return ["0.12.2", "0.12.3", "0.12.4"].includes(report.engineVersion)
    ? ["precision"]
    : ["original"];
}

/** A deterministic presentation layer. This does not change scanner coverage or authorize publication. */
export function buildServiceReport(
  input: unknown,
  renderingProfile?: ServiceReportRenderingProfile,
): ServiceReport {
  const report = assessmentReportSchema.parse(input);
  const profiles = serviceReportRenderingProfiles(report);
  const selectedProfile = renderingProfile ?? profiles[0]!;
  if (!profiles.includes(selectedProfile))
    throw new Error("Unsupported service report rendering profile");
  const precisionRendering = selectedProfile === "precision";
  // Reproduce historical artifacts and their LLM binding with their old semantics.
  const scoped = !legacyServiceReportVersions.has(report.engineVersion);
  const reachabilityScoped = scoped && report.engineVersion !== "0.9.0";
  const extendedDiagnostics = [
    "0.12.0",
    "0.12.1",
    "0.12.2",
    "0.12.3",
    "0.12.4",
  ].includes(report.engineVersion);
  const groupAnalysisGaps = extendedDiagnostics;
  const output: ServiceReport = {
    serviceReportVersion: scoped ? "1.1.0" : "1.0.0",
    inputSha256: report.inputSha256,
    engineVersion: report.engineVersion,
    assessmentStatus: report.status,
    executionStatus: report.status === "error" ? "failed" : "completed",
    analysisStatus:
      report.status === "error"
        ? "failed"
        : report.status === "analyzed"
          ? "complete"
          : "review_required",
    staticCoverageStatus:
      report.status === "error" ? "not_evaluated" : "within_supported_profile",
    workflowExecution: "not_run",
    decision: report.status === "error" ? "inconclusive" : report.decision,
    publication: "requires_service_authorization",
    vulnerabilityCount: "not_established",
    ...(scoped
      ? {
          serviceScope: {
            ...initialServiceScope,
            usageNoticeCount: 0,
            excludedScopeNoticeCount: 0,
            highRiskFindingCount: 0,
            ...(reachabilityScoped
              ? { sinkReachableGapCount: 0, isolatedGapCount: 0 }
              : {}),
            securityReviewRequired: report.status === "error",
          },
        }
      : {}),
    headline:
      report.status === "error"
        ? "검사를 완료하지 못했습니다"
        : "정적 검사 결과를 확인하세요",
    explanation:
      report.status === "error"
        ? "입력 또는 검사 실행 오류가 발생했습니다. 이 결과를 안전 판정으로 사용하지 마세요."
        : "발견한 위험 후보, 확인한 기능, 분석하지 못한 위치와 사용 전 확인할 조건을 나누어 제공합니다. 워크플로는 실행하지 않았습니다.",
    functions: [],
    findings: [],
    observations: [],
    analysisGaps: [],
    environmentChecks: [],
    scopeNotes: [],
    counts: emptyCounts(),
    omitted: emptyCounts(),
    truncated: false,
  };
  const reachableByFile = new Map<string, Set<string> | "all">();
  if (reachabilityScoped && report.status !== "error") {
    for (const file of report.files) {
      reachableByFile.set(
        file.analysisKey,
        computeSinkReachableNodes(
          file,
          report.subworkflows,
          extendedDiagnostics,
        ),
      );
    }
  }
  const seen = new Set<string>();
  const addDiagnostic = (
    group: DiagnosticGroup,
    card: z.infer<typeof diagnosticCardSchema>,
    sinkBound = false,
  ) => {
    const key = `${group}:${card.id}`;
    if (seen.has(key)) return;
    seen.add(key);
    output.counts[group]++;
    if (
      group === "analysisGaps" &&
      reachabilityScoped &&
      output.serviceScope &&
      output.serviceScope.sinkReachableGapCount !== undefined &&
      output.serviceScope.isolatedGapCount !== undefined
    ) {
      const analysisKey = card.reference.analysisKey;
      const nodeKey = card.location.nodeKey;
      const reachable =
        analysisKey === null
          ? "all"
          : (reachableByFile.get(analysisKey) ?? "all");
      if (
        sinkBound ||
        nodeKey === null ||
        reachable === "all" ||
        reachable.has(nodeKey)
      )
        output.serviceScope.sinkReachableGapCount++;
      else output.serviceScope.isolatedGapCount++;
    }
    if (output[group].length < serviceReportLimits.itemsPerGroup)
      output[group].push(card);
    else output.omitted[group]++;
  };
  const addFileError = (
    file: FileAssessment | undefined,
    message: string,
    code: string,
  ) => {
    const id = digest([file?.analysisKey ?? report.inputSha256, code]);
    addDiagnostic("analysisGaps", {
      id,
      reference: {
        analysisKey: file?.analysisKey ?? null,
        inputSha256: file?.inputSha256 ?? report.inputSha256,
        kind: "file",
        id,
      },
      location: { nodeKey: null, pointer: "" },
      code,
      title: "검사 실행 오류",
      explanation: message,
      action:
        "입력과 워커 실행 환경을 확인한 뒤 다시 검사하세요. 실패한 항목은 통과로 처리하지 않습니다.",
    });
  };
  if (report.status === "error") {
    addFileError(
      undefined,
      "입력 또는 격리된 검사 실행을 완료하지 못했습니다. 원본 보고서의 오류 코드를 확인하세요.",
      "assessment_failed",
    );
    return serviceReportSchema.parse(output);
  }
  for (const file of report.files) {
    const summary = file.functionSummary;
    const activeNodes = summary?.nodes.filter((node) => !node.disabled) ?? [];
    const capabilities = [
      ...new Set(
        activeNodes.map(
          (node) => capabilityNames[node.kind] ?? capabilityNames.unknown!,
        ),
      ),
    ];
    output.functions.push({
      analysisKey: file.analysisKey,
      inputSha256: file.inputSha256,
      depth: file.depth,
      summaryAvailable: summary !== undefined,
      nodeCount: summary?.nodes.length ?? 0,
      activeNodeCount: activeNodes.length,
      declaredCapabilities: capabilities,
      explanation: summary
        ? `활성 노드 ${activeNodes.length}개에서 선언된 기능: ${capabilities.length ? capabilities.join(", ") : "없음"}. 실제 업무 목적과 실행 순서는 별도 확인 대상입니다.`
        : "이 버전의 보고서에는 기능 구조 요약이 없습니다. 원본 정의를 확인하세요.",
      businessPurpose: "not_verified",
      policyDecision: file.policy.decision,
      publicationStatus: file.policy.publication.status,
    });
    if (file.base.status === "error") {
      output.executionStatus = "completed_with_errors";
      addFileError(
        file,
        "이 파일의 기본 정적 검사가 실패했습니다. 다른 파일이나 확장 검사의 결과만으로 전체 통과를 판단하지 마세요.",
        "file_analysis_failed",
      );
    }
    if (
      file.tools.gitleaks.status === "error" ||
      file.tools.native.modes.some((mode) => mode.status === "error")
    ) {
      output.executionStatus = "completed_with_errors";
      addFileError(
        file,
        "이 파일에서 하나 이상의 검사 도구가 실패하여 해당 검사 범위가 누락되었습니다.",
        "inspection_tool_failed",
      );
    }
    const rules = [
      ...(file.base.status === "error" ? [] : file.base.rules),
      ...file.extensionRules,
    ];
    const groupedAnalysisGaps = new Map<
      string,
      {
        card: z.infer<typeof diagnosticCardSchema>;
        categories: Set<string>;
        count: number;
        sinkBound: boolean;
      }
    >();
    const fileFindingCandidates: {
      finding: Finding;
      relatedFindingIds: string[];
    }[] = [];
    for (const rule of rules) {
      // Extent and sensitivity are separate raw facts but describe one transfer.
      // Keep original assessment IDs for comparisons; combine only display cards.
      const transferCodes = new Set([
        "secret_candidate_transferred",
        "personal_data_candidate_transferred",
        "whole_object_transferred",
        "console_output_call_candidate",
      ]);
      const transferGroups = new Map<string, typeof rule.findings>();
      for (const item of rule.findings) {
        // Historical inspections bind their original cards and LLM context.
        // Grouping was introduced with assessment 1.1.0 / engine 0.11.0.
        if (report.assessmentVersion !== "1.1.0") continue;
        if (!item.evidence.some((e) => transferCodes.has(e.code))) continue;
        const key = JSON.stringify(item.location);
        const group = transferGroups.get(key) ?? [];
        group.push(item);
        transferGroups.set(key, group);
      }
      const mergedIds = new Set<string>();
      const groupedFindingIds = new Map<string, string[]>();
      const displayFindings = rule.findings
        .map((item) => {
          const group = transferGroups.get(JSON.stringify(item.location));
          if (!group || !group.includes(item) || group.length < 2) return item;
          const ordered = [...group].sort(
            (a, b) =>
              ({ info: 0, low: 1, medium: 2, high: 3 })[b.severity] -
                { info: 0, low: 1, medium: 2, high: 3 }[a.severity] ||
              a.id.localeCompare(b.id),
          );
          if (item.id !== ordered[0]!.id) {
            mergedIds.add(item.id);
            return item;
          }
          groupedFindingIds.set(
            item.id,
            group.map((entry) => entry.id),
          );
          return {
            ...item,
            evidence: [
              ...new Map(
                group
                  .flatMap((entry) => entry.evidence)
                  .map((entry) => [JSON.stringify(entry), entry]),
              ).values(),
            ],
          };
        })
        .filter((item) => !mergedIds.has(item.id));
      for (const finding of displayFindings) {
        fileFindingCandidates.push({
          finding,
          relatedFindingIds: groupedFindingIds.get(finding.id) ?? [finding.id],
        });
      }
      for (const diagnostic of rule.diagnostics) {
        const legacyDescription =
          (currentDiagnosticEngine(report.engineVersion) &&
          diagnostic.code === "code_guard_blocks_normal_path"
            ? extendedDiagnosticDescriptions.get(diagnostic.code)
            : undefined) ??
          diagnosticDescriptions.get(diagnostic.code) ??
          (extendedDiagnostics
            ? extendedDiagnosticDescriptions.get(diagnostic.code)
            : undefined);
        const cause = classifyCoverageCause(diagnostic.code, {
          extended: extendedDiagnostics,
          current: currentDiagnosticEngine(report.engineVersion),
        });
        const known =
          legacyDescription !== undefined ||
          (scoped && cause.kind !== "unclassified");
        const group = scoped
          ? serviceDiagnosticDisposition(diagnostic.code, {
              extended: extendedDiagnostics,
              current: currentDiagnosticEngine(report.engineVersion),
            })
          : (legacyDescription ?? unknownDiagnostic).group;
        const description =
          scoped && cause.kind !== "unclassified"
            ? {
                group,
                title:
                  group === "environmentChecks"
                    ? "사용 전 확인할 운영 조건"
                    : group === "scopeNotes"
                      ? "초기 서비스 검사 범위 안내"
                      : (legacyDescription?.title ??
                        "추가 보안 분석이 필요한 항목"),
                explanation: cause.explanation,
                action: cause.nextStep,
              }
            : (legacyDescription ?? unknownDiagnostic);
        const location = displayLocation(diagnostic.location);
        const canonicalCode = known
          ? diagnostic.code
          : "unrecognized_diagnostic";
        const sinkBound =
          (!groupAnalysisGaps || canonicalCode !== "opaque_node_effects") &&
          ["request_auth", "output", "transport", "dependencies"].includes(
            rule.category,
          );
        const card = {
          id: digest([file.analysisKey, "diagnostic", diagnostic.id]),
          reference: {
            analysisKey: file.analysisKey,
            inputSha256: file.inputSha256,
            kind: "diagnostic" as const,
            id: diagnostic.id,
          },
          location,
          code: canonicalCode,
          title: description.title,
          explanation: description.explanation,
          action: description.action,
        };
        if (groupAnalysisGaps && group === "analysisGaps") {
          const gapKey = `${file.analysisKey}:${location.nodeKey ?? ""}:${canonicalCode}`;
          const existing = groupedAnalysisGaps.get(gapKey);
          const categoryLabel = categoryNames[rule.category];
          if (!existing) {
            groupedAnalysisGaps.set(gapKey, {
              card,
              categories: new Set([categoryLabel]),
              count: 1,
              sinkBound,
            });
          } else {
            existing.categories.add(categoryLabel);
            existing.count++;
            existing.sinkBound = existing.sinkBound || sinkBound;
          }
          continue;
        }
        addDiagnostic(group, card, sinkBound);
      }
    }
    const cardSeverityRank: Record<Finding["severity"], number> = {
      info: 0,
      low: 1,
      medium: 2,
      high: 3,
    };
    const dedupedFindings: {
      finding: Finding;
      relatedFindingIds: string[];
    }[] = [];
    for (const entry of fileFindingCandidates) {
      const nodeKey = entry.finding.location.nodeKey;
      const primaryCode = entry.finding.evidence[0]?.code;
      const match =
        precisionRendering &&
        report.assessmentVersion === "1.1.0" &&
        nodeKey !== null &&
        primaryCode !== undefined
          ? dedupedFindings.find((existing) => {
              if (
                existing.finding.location.nodeKey !== nodeKey ||
                existing.finding.category !== entry.finding.category ||
                existing.finding.evidence[0]?.code !== primaryCode
              )
                return false;
              const a = existing.finding.location.pointer;
              const b = entry.finding.location.pointer;
              return a === b || a.startsWith(b + "/") || b.startsWith(a + "/");
            })
          : undefined;
      if (!match) {
        dedupedFindings.push({
          finding: entry.finding,
          relatedFindingIds: [...entry.relatedFindingIds],
        });
        continue;
      }
      const rankDiff =
        cardSeverityRank[entry.finding.severity] -
        cardSeverityRank[match.finding.severity];
      const preferIncoming =
        rankDiff > 0 ||
        (rankDiff === 0 &&
          entry.finding.location.pointer.length >
            match.finding.location.pointer.length);
      const winner = preferIncoming ? entry.finding : match.finding;
      const mergedEvidence = [
        ...new Map(
          [...match.finding.evidence, ...entry.finding.evidence].map((ev) => [
            JSON.stringify(ev),
            ev,
          ]),
        ).values(),
      ];
      match.finding = {
        ...winner,
        evidence: mergedEvidence,
      };
      match.relatedFindingIds = [
        ...new Set([...match.relatedFindingIds, ...entry.relatedFindingIds]),
      ];
    }
    for (const entry of dedupedFindings) {
      const finding = entry.finding;
      const group = finding.severity === "info" ? "observations" : "findings";
      const card = findingCard(
        file,
        finding,
        scoped,
        entry.relatedFindingIds,
        report.assessmentVersion === "1.1.0",
      );
      if (seen.has(card.id)) continue;
      seen.add(card.id);
      output.counts[group]++;
      if (output.serviceScope && finding.severity === "high")
        output.serviceScope.highRiskFindingCount++;
      if (output[group].length < serviceReportLimits.itemsPerGroup)
        output[group].push(card);
      else output.omitted[group]++;
    }
    for (const entry of groupedAnalysisGaps.values()) {
      if (entry.count === 1) {
        addDiagnostic("analysisGaps", entry.card, entry.sinkBound);
        continue;
      }
      const suffix = ` (영향 검사 영역: ${[...entry.categories].join(", ")})`;
      const baseExplanation =
        entry.card.explanation.length + suffix.length <= 512
          ? entry.card.explanation
          : entry.card.explanation.slice(
              0,
              Math.max(1, 512 - suffix.length - 1),
            ) + "…";
      const explanation = baseExplanation + suffix;
      addDiagnostic(
        "analysisGaps",
        {
          ...entry.card,
          id: digest([
            file.analysisKey,
            "diagnostic_group",
            entry.card.location.nodeKey ?? "",
            entry.card.code,
          ]),
          explanation:
            explanation.length <= 512 ? explanation : explanation.slice(0, 512),
        },
        entry.sinkBound,
      );
    }
  }
  for (const link of report.subworkflows) {
    if (link.status === "disabled" || link.status === "definition_analyzed")
      continue;
    const parent = report.files.find(
      (file) => file.analysisKey === link.parentAnalysisKey,
    )!;
    const id = digest([link.parentAnalysisKey, link.caller, link.status]);
    const selfReentry = link.codes.includes(
      "subworkflow_self_reentry_static_only",
    );
    const selfTriggerMissing = link.codes.includes(
      "subworkflow_self_trigger_missing",
    );
    addDiagnostic(
      "analysisGaps",
      {
        id,
        reference: {
          analysisKey: parent.analysisKey,
          inputSha256: parent.inputSha256,
          kind: "subworkflow",
          id,
        },
        location: displayLocation(link.caller),
        code: selfReentry
          ? "subworkflow_self_reentry_unverified"
          : selfTriggerMissing
            ? "subworkflow_self_trigger_missing"
            : "subworkflow_definition_unresolved",
        title: selfReentry
          ? "같은 워크플로 재진입을 정적으로만 확인함"
          : selfTriggerMissing
            ? "자기 재진입 대상 트리거를 찾지 못함"
            : "하위 워크플로를 검사하지 못함",
        explanation: selfReentry
          ? "이 노드가 $workflow.id 또는 같은 파일 ID로 현재 워크플로의 Execute Workflow Trigger를 다시 호출하는 구성을 확인했습니다. 정적 흐름은 같은 파일의 트리거로 연결했으나 실제 재진입·매개변수 타입·권한 경계는 실행 환경에서 검증되지 않았습니다."
          : selfTriggerMissing
            ? "현재 워크플로 자신을 호출하도록 설정되어 있지만 활성화된 Execute Workflow Trigger 노드를 찾지 못했습니다."
            : "하위 정의가 없거나 유효하지 않거나 순환·검사 한도에 도달해 호출 대상 전체를 확인하지 못했습니다.",
        action: selfReentry
          ? "재진입 시 입력 검증·권한 분리·종료 조건과 호출 깊이 제한을 확인하세요."
          : selfTriggerMissing
            ? "대상 워크플로 ID와 Execute Workflow Trigger 노드 활성화 여부를 확인하세요."
            : "정확한 하위 워크플로 정의와 파일 해시를 확인해 함께 재검사하세요. 누락된 자식을 안전하다고 간주하지 않습니다.",
      },
      true,
    );
  }
  if (
    output.executionStatus === "completed_with_errors" &&
    output.assessmentStatus === "analyzed"
  )
    output.assessmentStatus = "partial";
  if (output.counts.analysisGaps) output.staticCoverageStatus = "gaps_present";
  if (output.serviceScope) {
    output.analysisStatus =
      output.executionStatus === "completed" && output.counts.analysisGaps === 0
        ? "complete"
        : "review_required";
    output.serviceScope.usageNoticeCount = output.counts.environmentChecks;
    output.serviceScope.excludedScopeNoticeCount = output.counts.scopeNotes;
    output.serviceScope.securityReviewRequired =
      output.executionStatus !== "completed" ||
      output.counts.analysisGaps > 0 ||
      output.serviceScope.highRiskFindingCount > 0 ||
      ["block", "review"].includes(output.decision);
  }
  // Korean explanations can expand a bounded input report substantially.
  // Every omitted card remains in counts; the assessment is authoritative.
  let outputBytes = Buffer.byteLength(JSON.stringify(output));
  const byteTarget = serviceReportLimits.bytes - 4096;
  for (const group of [
    "observations",
    "scopeNotes",
    "environmentChecks",
    "findings",
    "analysisGaps",
  ] as const) {
    while (outputBytes > byteTarget && output[group].length > 0) {
      const removed = output[group].pop()!;
      outputBytes -= Buffer.byteLength(JSON.stringify(removed));
      output.omitted[group]++;
    }
  }
  output.truncated = groups.some((group) => output.omitted[group] > 0);
  output.headline =
    output.executionStatus === "completed_with_errors"
      ? "검사 도구 오류와 남은 확인 항목이 있습니다"
      : output.counts.analysisGaps
        ? "검사 결과와 분석하지 못한 위치를 확인하세요"
        : output.counts.findings
          ? "검토할 위험 후보와 사용 조건이 있습니다"
          : "지원 범위의 검사 결과와 사용 조건을 확인하세요";
  return serviceReportSchema.parse(output);
}
