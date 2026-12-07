export const causeKinds = [
  "environment_evidence",
  "definition_input",
  "analyzer_extension",
  "mixed_provenance",
  "scope_boundary",
  "unclassified",
] as const;
export type CauseKind = (typeof causeKinds)[number];
export type Cause = {
  kind: CauseKind;
  scopeOnly: boolean;
  explanation: string;
  nextStep: string;
};
const causes = new Map<string, Cause>();
const extendedCauses = new Map<string, Cause>();
function registerInto(
  target: Map<string, Cause>,
  codes: string,
  cause: Cause,
): void {
  for (const code of codes.trim().split(/\s+/)) {
    if (causes.has(code) || extendedCauses.has(code))
      throw new Error(`Duplicate coverage cause: ${code}`);
    target.set(code, cause);
  }
}
function register(codes: string, cause: Cause): void {
  registerInto(causes, codes, cause);
}
function registerExtended(codes: string, cause: Cause): void {
  registerInto(extendedCauses, codes, cause);
}
register(
  `runtime_evidence_missing database_runtime_schema_and_permissions_unverified
   filesystem_permissions_and_path_scope_unverified remote_host_permissions_and_directory_unverified
   ai_runtime_invocation_and_permissions_unverified model_tool_query_and_execution_unverified
   ai_tool_approval_and_access_unverified ai_approval_evidence_missing
   ai_code_tool_sandbox_and_effects_unverified authentication_credential_reference_missing
   approval_subject_and_runtime_enforcement_unverified tool_effect_actual_permissions_unverified
   idempotency_server_enforcement_unverified memory_subject_boundary_unverified
   idempotency_scope_or_server_contract_unverified tool_approval_policy_or_path_unverified
   retry_approval_scope_unresolved error_catch_and_storage_scope_unverified execution_cycle_limit_unverified
   code_guard_blocks_normal_path`,
  {
    kind: "environment_evidence",
    scopeOnly: false,
    explanation:
      "실제 실행 계정·파일·DB·SSH·AI 도구의 권한과 승인 근거가 필요합니다.",
    nextStep:
      "사용 전에 실행 계정의 최소 권한과 승인 절차를 확인하세요. 서비스가 비밀키나 환경 자료 입력을 요구하는 항목은 아닙니다.",
  },
);
// The historical cause is retained above for immutable report replay.
const currentCodeGuardCause: Cause = {
  kind: "scope_boundary",
  scopeOnly: true,
  explanation: "상위 Code 가드가 정상 경로를 중단하는 것으로 분석됐습니다.",
  nextStep: "가드 조건(jsCode)과 오류 처리·우회 경로를 확인하세요.",
};
register(
  `dns_redirect_and_network_access_unverified destination_access_unverified
   redirect_destination_unverified provider_endpoint_from_credentials_unverified
   ai_model_endpoint_from_credentials_unverified`,
  {
    kind: "environment_evidence",
    scopeOnly: false,
    explanation:
      "실제 목적지·DNS·리다이렉트·네트워크 접근은 JSON만으로 확정할 수 없습니다.",
    nextStep: "배포 환경에서 최종 목적지와 허용 네트워크 범위를 확인하세요.",
  },
);
register(
  `model_processing_and_retention_unverified response_recipient_authorization_unverified
   instance_workflow_link_included transfer_policy_not_configured ai_model_transfer_policy_not_configured
   error_storage_visibility_unverified ai_vector_transfer_policy_not_configured
   ai_vector_store_endpoint_and_access_unverified ai_embedding_endpoint_from_credentials_unverified`,
  {
    kind: "environment_evidence",
    scopeOnly: false,
    explanation:
      "실제 데이터의 수신·공유·보존을 허용하는 업무 정책이 확인되지 않았습니다.",
    nextStep:
      "수신 대상, 데이터 종류, 외부 AI 사용과 보존 범위를 운영 정책에 맞춰 확인하세요.",
  },
);
register(
  `external_node_package_evidence_missing installed_package_version_and_content_missing`,
  {
    kind: "environment_evidence",
    scopeOnly: false,
    explanation:
      "실제로 설치된 외부 노드 패키지의 버전과 내용이 제공되지 않았습니다.",
    nextStep:
      "사용 전에 설치된 외부 노드의 출처·정확한 버전·업데이트 상태를 확인하세요. JSON에 없는 실제 설치 내용을 검사했다고 보증하지 않습니다.",
  },
);
register(
  `trigger_payload_schema_unverified trigger_runtime_data_unverified service_response_shape_unverified
   read_response_classification_unverified sheet_headers_runtime_unverified sheet_empty_header_fallback_possible
   ai_memory_content_and_session_isolation_unverified ai_memory_context_content_unverified
   ai_retrieved_content_and_access_unverified ai_retrieved_context_content_unverified
   ai_model_invocation_and_output_unverified model_invocation_and_output_unverified
   ai_model_selection_and_fallback_unverified ai_generation_output_unverified
   ai_output_parser_retry_model_content_unverified ai_tool_arguments_and_result_unverified
   ai_tool_or_context_result_unverified ai_generated_argument_or_retry_content_unverified
   ai_prompt_influence_on_tool_selection_unverified model_tool_invocation_unverified
   ai_model_context_sensitivity_unverified
   automatic_mapping_selection_unverified ai_document_binary_content_unverified ai_binary_prompt_content_unverified
   ai_vector_query_and_results_unverified ai_vector_runtime_operations_unverified`,
  {
    kind: "environment_evidence",
    scopeOnly: false,
    explanation:
      "외부 입력·응답·검색 자료·메모리·모델의 실제 출력은 정의에 포함되지 않습니다.",
    nextStep:
      "익명화한 입력·응답 구조와 데이터 분류를 확인하세요. 모델의 미래 출력은 정적 검사로 보장하지 않습니다.",
  },
);
register(
  `subworkflow_content_not_provided subworkflow_definition_not_supplied
   binary_payload_unavailable binary_body_content_unverified
   required_send_field_missing ai_required_model_connection_missing ai_required_output_parser_missing
   remote_working_directory_unavailable error_payload_unavailable
   ai_required_embedding_connection_missing ai_required_document_connection_missing
   ai_document_binary_input_missing ai_required_vector_store_connection_missing
   ai_required_retriever_connection_missing ai_required_fallback_model_missing ai_binary_prompt_input_missing
   input_not_connected`,
  {
    kind: "definition_input",
    scopeOnly: false,
    explanation:
      "하위 정의·연결·필수 필드·별도 파일 등 분석할 입력이 빠졌습니다. 실제 팀 API 연결과는 별개입니다.",
    nextStep:
      "표시된 설정·연결 오류를 수정하고 재검사하세요. 참조된 하위 정의나 별도 파일의 내부는 검사되지 않았으며 보안 확인이 필요합니다.",
  },
);
register(
  `nlp_english_model_profile nlp_metadata_formats_only nlp_program_formats_only
   nlp_template_literal_text_only nlp_json_string_values_only nlp_technical_entity_filtered nlp_chunked_text_profile
   python_static_profile_limited code_bounded_flow_partial ai_disabled_node_not_invoked
   javascript_semantics_partially_analyzed code_logging_semantics_partial code_logging_and_sensitivity_partially_analyzed`,
  {
    kind: "scope_boundary",
    scopeOnly: true,
    explanation:
      "지원하는 언어·텍스트·정적 해석 범위를 알리는 진단입니다. 이것만으로 구현 오류나 취약점이라는 뜻은 아닙니다.",
    nextStep:
      "지원 범위를 결과와 함께 표시하세요. 한국어 문맥 탐지와 실제 실행 보증은 이 결과에서 제공하지 않습니다.",
  },
);
register(`model_attack_resistance_and_value_flow_unverified`, {
  kind: "scope_boundary",
  scopeOnly: false,
  explanation:
    "모델의 공격 저항성과 실행 중 값의 흐름은 정적 분석만으로 입증되지 않습니다.",
  nextStep:
    "정의에서 관측한 경로와 모델의 실제 행동 검증을 구분하세요. LLM 설명을 안전성 증거로 승격하지 않습니다.",
});
register(
  `payload_provenance_unresolved input_provenance_unresolved recipient_provenance_unresolved
   field_projection_partial transferred_data_sensitivity_unverified response_data_sensitivity_unverified
   http_destination_provenance_unresolved http_resource_provenance_unresolved transport_url_unresolved
   destination_locator_unresolved recipient_identity_unresolved command_input_origin_unresolved
   local_file_path_provenance_unresolved database_input_provenance_unresolved
   resource_mapping_schema_unresolved
   json_parse_shape_unverified code_collection_shape_unverified code_collection_cardinality_unverified
   collection_cardinality_unverified string_split_cardinality_unverified code_collection_index_unverified
   code_branch_field_optional code_spread_shape_unverified code_array_spread_shape_unverified
   merge_item_alignment_unverified item_order_unverified record_match_selection_unverified ai_prompt_value_unresolved
   subworkflow_binding_value_changed set_literal_key_resolution_unverified set_binary_json_assignment_unverified set_nested_overwrite_unresolved
   sql_parameter_mapping_data_dependent direct_reference_unconnected code_language_unresolved code_identifier_unresolved
   code_await_result_unverified code_flatmap_shape_unverified code_collection_empty_or_unavailable code_builtin_result_unverified
   ai_tool_example_derived_schema_content_unverified error_payload_provenance_unresolved
   error_payload_json_unverified error_payload_object_unverified
   binary_provenance_unresolved binary_source_field_unresolved binary_assignment_selection_unresolved
   ai_document_options_unresolved ai_document_metadata_unresolved ai_document_selector_unresolved
   ai_vector_query_input_unresolved ai_document_provenance_unresolved ai_vector_transfer_policy_unresolved
   ai_lookup_tool_destination_unresolved`,
  {
    kind: "mixed_provenance",
    scopeOnly: false,
    explanation:
      "앞선 변환의 미지원과 실제 입력 구조 부족이 모두 가능한 미확정 값입니다. 이 진단 코드만으로 원인을 단정할 수 없습니다.",
    nextStep:
      "같은 노드와 상위 경로의 근거를 함께 확인하세요. 먼저 변환 해석을 보완하고 남는 실제 구조·데이터 분류만 확인하세요.",
  },
);
registerExtended(
  `ai_sql_tool_permissions_and_query_effect_unverified ai_retrieval_tool_query_and_context_unverified
   ai_builtin_tool_permissions_and_results_unverified ai_runtime_approval_enforcement_unverified
   ai_runtime_context_content_unverified approval_requirement_declared_absent
   runtime_approval_enforcement_unverified upstream_authentication_not_independently_verified
   package_advisory_status_unknown synthetic_receipt_not_independently_reexecuted
   database_deletion_scope_unverified database_filter_and_result_scope_unverified
   database_match_columns_and_effect_unverified policy_not_provided policy_rule_missing
   ephemeral_recipient_authorization_unverified redirect_target_authorization_unverified
   jwt_signing_credentials_unverified document_write_controls_unverified
   last_response_order_unverified runtime_transferred_data_sensitivity_unverified`,
  {
    kind: "environment_evidence",
    scopeOnly: false,
    explanation:
      "실제 권한·승인·보존·자격 증명 정책이나 실행 대상의 런타임 상태는 정적 JSON만으로 검증할 수 없습니다.",
    nextStep:
      "운영 환경에서 권한·승인 절차·정책 허용 범위와 실제 대상을 확인하세요.",
  },
);
registerExtended(
  `binary_response_content_unavailable command_content_missing http_destination_unavailable
   javascript_source_missing javascript_source_unavailable query_unavailable
   request_body_field_unavailable request_url_unavailable set_raw_json_unavailable
   branch_output_unavailable native_python_source_missing`,
  {
    kind: "definition_input",
    scopeOnly: false,
    explanation:
      "설정값·코드·하위 워크플로·바이너리 등 검사에 필요한 입력 정의가 비어 있거나 제공되지 않았습니다.",
    nextStep:
      "누락된 노드 입력, 코드, URL 또는 하위 워크플로 정의를 보완한 뒤 다시 검사하세요.",
  },
);
registerExtended(
  `aggregate_array_property_unresolved aggregate_dotted_key_resolution_unverified
   aggregate_duplicate_field_unresolved aggregate_excluded_unknown_fields
   aggregate_fields_unresolved aggregate_flatten_shape_unverified
   aggregate_mode_unresolved aggregate_null_filter_alignment_unverified
   aggregate_options_unresolved branch_guard_semantics_unresolved
   switch_expression_mode_unresolved switch_rules_unavailable
   merge_branch_mode_unsupported merge_input_selection_unresolved
   merge_match_cardinality_unresolved merge_matching_semantics_unresolved
   merge_mode_unsupported merge_output_unresolved merge_suffix_fields_unresolved
   set_assignment_type_unresolved set_assignments_unresolved set_dynamic_field_unresolved
   set_exclusion_whole_object_partial set_include_fields_unresolved set_include_unresolved
   set_mode_unsupported set_options_unresolved json_parse_content_unresolved
   origin_projection_unresolved transformed_field_projection_unresolved
   unsafe_field_reference item_lineage_unresolved trigger_input_connection_unresolved
   webhook_output_unresolved webhook_raw_body_shape_unresolved
   subworkflow_argument_and_return_flow_unresolved subworkflow_argument_context_unresolved
   workflow_tool_child_output_unresolved workflow_tool_model_argument_unverified
   workflow_tool_response_possible_influence sql_dynamic_expression_unresolved
   sql_identifier_value_binding_not_equivalent sql_lexical_boundary_unresolved
   sql_native_parameter_mapping_unverified sql_parameter_expression_unresolved
   sql_quoted_parameter_mapping_unverified sql_string_escape_context_unverified
   query_language_parameter_name_unresolved http_destination_format_unresolved
   request_url_invalid request_body_method_unresolved request_body_mode_unresolved
   request_body_shape_unresolved request_body_toggle_unresolved response_mode_unresolved
   response_projection_unresolved response_headers_shape_unresolved
   last_response_source_unresolved tool_argument_provenance_unresolved
   upstream_authentication_node_binding_unresolved credential_node_binding_unresolved
   package_node_binding_unresolved dynamic_certificate_validation_option`,
  {
    kind: "mixed_provenance",
    scopeOnly: false,
    explanation:
      "분기·집계·병합·매핑·SQL 바인딩·표현식의 입력 출처나 형태를 정적으로 완전히 좁히지 못했습니다.",
    nextStep:
      "노드의 입력 데이터 구조와 필드 매핑, 동적 표현식 사용 부위를 직접 확인하세요.",
  },
);
registerExtended(
  `code_log_abrupt_completion_limit code_log_alias_set_limit code_log_array_element_limit
   code_log_array_length_unresolved code_log_array_rest_extent_unresolved
   code_log_call_argument_limit code_log_deferred_candidate_summary
   code_log_delete_target_unresolved code_log_dynamic_accessor_unresolved
   code_log_dynamic_literal_key_unresolved code_log_dynamic_property_unresolved
   code_log_exception_state_limit code_log_generator_body_deferred
   code_log_generator_resumption_unresolved code_log_heap_candidate_limit
   code_log_heap_candidate_summary code_log_heap_cycle code_log_heap_depth_limit
   code_log_heap_refresh_limit code_log_iterator_effect_unresolved
   code_log_object_copy_unresolved code_log_object_rest_key_unresolved
   code_log_prototype_effect_unresolved code_log_proxy_effect_unresolved
   code_log_return_completion_limit code_log_serialization_accessor_effect
   code_log_serialization_custom_unresolved code_log_serialization_cycle
   code_log_serialization_limit code_log_serialization_replacer_unresolved
   code_log_spread_arity_unresolved code_log_spread_property_limit`,
  {
    kind: "analyzer_extension",
    scopeOnly: false,
    explanation:
      "Code 노드의 로그·객체·제어 흐름을 안전한 분석 예산 안에서 보수적으로 요약했거나 동적 구문을 만났습니다.",
    nextStep:
      "Code 노드의 동적 속성 접근·반복·직렬화 로직과 실제 출력·로그 대상을 직접 확인하세요.",
  },
);
registerExtended(
  `code_closure_mutation_unresolved code_expression_unresolved code_finally_semantics_unresolved
   code_function_self_binding_unresolved code_mapping_unsupported
   code_nested_alias_mutation_unresolved code_object_key_unresolved
   code_parameter_binding_unresolved code_prototype_semantics_unresolved
   code_source_binding_unresolved code_statement_depth_limit expression_ast_limit
   expression_size_limit flow_field_limit finding_limit candidate_limit
   parameter_value_analysis_limit response_headers_limit model_json_data_limit
   subworkflow_argument_summary_limit subworkflow_binding_limit workflow_tool_influence_limit
   context_rule_result_limit ai_context_depth_limit ai_evidence_location_limit
   ai_parameter_inspection_limit ai_context_cycle_unresolved ai_disabled_context_not_invoked
   ai_example_derived_schema_content_unverified ai_fallback_selector_unresolved
   ai_from_ai_declaration_unresolved ai_output_parser_retry_selector_unresolved
   ai_output_parser_selector_unresolved ai_parser_schema_selector_unresolved
   ai_tool_schema_enablement_unresolved ai_tool_subworkflow_content_and_access_unverified
   ai_tool_workflow_source_unresolved ai_tool_workflow_target_unresolved
   approval_agent_version_unresolved approval_barrier_profile_unresolved
   approval_message_argument_visibility_unresolved custom_error_output_completion_unresolved
   declared_required_capability_unconfirmed effect_argument_activation_unresolved
   effect_node_version_unresolved effect_operation_unresolved effect_query_operation_unresolved
   effect_service_operation_unresolved model_code_argument_effects_partial
   provider_error_payload_shape_unresolved retry_effect_operation_unresolved
   retry_settings_unresolved sheets_append_output_mode_unverified source_annotation_conflict
   source_annotation_limit tool_call_context_unresolved command_profile_unsupported
   shell_supply_chain_analysis_partial
   database_mapping_unresolved database_operation_profile_unsupported file_operation_unsupported
   file_operation_version_unsupported http_destination_profile_unsupported
   inline_subworkflow_not_analyzed input_port_unsupported javascript_parse_unavailable
   javascript_shell_option_unresolved node_missing subworkflow_cycle_unresolved
   subworkflow_definition_unresolved subworkflow_item_mode_unresolved subworkflow_return_unresolved
   subworkflow_terminal_semantics_unresolved subworkflow_trigger_contract_unresolved
   subworkflow_trigger_schema_unresolved subworkflow_type_conversion_unresolved
   workflow_tool_result_representation_unresolved workflow_tool_schema_enablement_unresolved
   model_json_data_parse_unverified model_json_data_structure_unverified
   runtime_package_version_conflict runtime_version_invalid synthetic_receipt_input_mismatch
   unsupported_authentication_mode unsupported_code_profile unsupported_database_operation
   unsupported_message_format unsupported_request_scheme unsupported_response_body_shape
   unsupported_response_mode unsupported_ssh_operation unsupported_ssh_resource
   unsupported_transport_options unsupported_transport_url native_cancelled native_failed
   native_invalid_input native_invalid_report native_model_or_dependency_unavailable
   native_tool_unavailable nlp_field_analysis_failed nlp_field_role_unresolved
   python_analysis_failed python_dynamic_import_unresolved python_wildcard_import_unresolved
   python_relative_import_binding_unresolved python_call_argument_limit
   python_call_effect_unresolved python_alias_value_limit
   python_function_flow_unresolved python_class_flow_unresolved
   python_deferred_flow_unresolved python_control_flow_unresolved
   tool_invalid_report tool_unavailable disabled_node_not_executed`,
  {
    kind: "analyzer_extension",
    scopeOnly: false,
    explanation:
      "현재 정적 규칙·도구·해석 프로파일이나 분석 예산의 한계로 일부 의미 또는 실행 결과를 완전히 판정하지 못했습니다.",
    nextStep:
      "표시된 노드의 설정·스크립트·외부 도구 상태를 직접 검토하고, 미확인 노드를 안전하다고 가정하지 마세요.",
  },
);
register(
  `opaque_node_effects expression_semantics_unsupported node_transform_unsupported
   partial_workflow_topology nonstandard_execution_semantics javascript_control_flow_partial
   ai_node_profile_unreviewed builtin_capability_profile_unreviewed node_execution_semantics_unresolved
   code_effects_partially_analyzed ai_node_semantics_unreviewed non_main_connection_semantics_unreviewed
   ai_prompt_expression_partial code_statement_profile_unresolved code_source_observations_only
   code_item_mode_unresolved ai_connection_contract_unresolved ai_context_connection_unresolved
   code_exception_value_unverified code_try_state_unresolved code_call_effect_unresolved
   object_expression_unsupported unsupported_node_version
   branch_type_validation_unresolved command_input_flow_partially_analyzed ai_model_request_expression_partial
   ai_model_request_profile_unreviewed unsupported_code_language
   sql_query_structure_unresolved sql_parameter_binding_unresolved unsupported_send_operation
   code_loop_summary_partial code_expression_profile_unresolved code_closure_capture_unresolved
   branch_guard_disjunction unsupported_expression ai_subnode_expression_item_binding_unverified
   code_object_mutation_unresolved javascript_profile_unsupported
   unsupported_log_code_profile message_reply_markup_unverified code_assignment_target_unresolved
   cyclic_dataflow service_output_port_unresolved code_return_shape_unresolved code_callback_mutation_unresolved
   sql_input_flow_partially_analyzed code_dynamic_index_unresolved
   code_function_profile_unresolved unsupported_error_output_profile unsupported_error_output_mode
   binary_provenance_cycle binary_conversion_profile_unresolved binary_error_output_unresolved
   ai_vector_profile_unreviewed ai_embedding_connection_unresolved ai_document_connection_unresolved
   ai_document_selection_unresolved ai_document_binary_selection_unresolved ai_document_splitter_unresolved
   ai_vector_query_connection_unresolved ai_vector_update_profile_unreviewed ai_vector_reranker_unreviewed
   ai_lookup_tool_request_content_unverified binary_pinned_output_unverified
   binary_connection_unresolved ai_chat_message_type_unresolved binary_expression_effects_unresolved
   code_loop_carried_state_unverified tool_cross_field_match
   code_logging_scope_unresolved code_log_loop_summary code_log_alias_mutation_unresolved
   code_log_call_unresolved code_log_scope_limit code_log_async_resumption_unresolved
   code_static_data_unverified node_parameter_reference_unresolved
   subworkflow_self_reentry_static_only subworkflow_self_reentry_unverified subworkflow_self_trigger_missing`,
  {
    kind: "analyzer_extension",
    scopeOnly: false,
    explanation:
      "현재 검사기가 처리하지 못하는 구문·노드·실행 방식이 남아 있습니다.",
    nextStep:
      "공식 노드 동작과 AST를 근거로 지원 프로필을 확장하고 양성·음성·미지원 회귀 사례로 검증하세요. 모든 동작의 완전 해석을 약속하지 않습니다.",
  },
);
register(
  `flow_budget_exceeded sql_template_limit expression_template_limit constant_inference_size_limit native_input_scope_limit
   parameter_expression_limit
   code_ast_profile_limit code_source_observation_limit code_source_size_limit code_token_observation_incomplete
   code_transfer_budget_exceeded code_value_shape_limit database_mapping_limit definition_diagnostic_limit
   definition_finding_limit definition_origin_limit native_field_size_limit native_total_text_limit native_finding_limit
   python_ast_limit python_alias_analysis_limit error_payload_analysis_limit
   binary_provenance_limit ai_document_analysis_limit javascript_ast_limit log_argument_limit flow_alternative_limit
   code_log_ast_limit code_log_transfer_limit code_log_source_limit code_log_value_shape_limit`,
  {
    kind: "analyzer_extension",
    scopeOnly: false,
    explanation:
      "검사 처리량·크기·복잡도 한도 때문에 일부 분석이 생략됐습니다.",
    nextStep:
      "누락 위치를 유지하면서 캐시·요약·예산 배분을 개선하고 자원 한도 회귀 검사를 수행하세요. 한도만 무제한으로 늘리지 않습니다.",
  },
);
register(
  `code_parse_unavailable expression_parse_unavailable expression_syntax_unsupported python_parse_unavailable nlp_json_text_unresolved`,
  {
    kind: "mixed_provenance",
    scopeOnly: false,
    explanation:
      "입력 구문 오류와 파서의 미지원 구문을 추가로 구별해야 합니다.",
    nextStep:
      "원문을 로컬에서 공식 구문·파서와 대조해 입력 수정 또는 파서 지원 확장을 결정하세요.",
  },
);
register(
  `code_log_deferred_candidate_limit code_log_candidate_metadata_widened`,
  {
    kind: "analyzer_extension",
    scopeOnly: false,
    explanation:
      "복잡한 Code 값의 참조를 한도 안에서 요약했습니다. 알려진 출처 후보는 보존하지만 모든 값과 실행 경로를 확인한 결과는 아닙니다.",
    nextStep:
      "해당 Code의 입력·로그·오류 경로와 보존된 출처를 함께 확인하세요. 후보가 없거나 공개 값이 포함돼 있다는 이유로 안전하다고 판단하지 않습니다.",
  },
);
register(
  `query_language_query_activation_unresolved query_language_endpoint_unresolved query_language_provenance_unresolved`,
  {
    kind: "mixed_provenance",
    scopeOnly: false,
    explanation:
      "쿼리 전송 여부·목적지·입력 출처를 정적으로 확정하지 못했습니다.",
    nextStep:
      "해당 HTTP 노드의 전송 설정과 상위 입력을 확인하세요. 저장된 비활성 필드나 URL encoding을 전송·방어 증거로 취급하지 않습니다.",
  },
);
register(
  `query_language_json_mapping_unresolved query_language_node_version_unresolved query_language_context_unresolved query_language_field_limit`,
  {
    kind: "analyzer_extension",
    scopeOnly: false,
    explanation:
      "Google 쿼리의 JSON 매핑·구문·버전 또는 필드 개수가 현재 지원 범위 밖입니다.",
    nextStep:
      "표시된 필드와 실제 전송 방식을 확인하고 필요한 부분을 별도로 검토하세요. DB SQL 검사나 쿼리 후보 부재로 안전을 판단하지 않습니다.",
  },
);
register(`nlp_literal_mapping_partial`, {
  kind: "analyzer_extension",
  scopeOnly: false,
  explanation:
    "문자열 일부가 분석 한도로 생략됐거나 후보 위치를 필드 단위로만 연결했습니다.",
  nextStep:
    "원문 필드와 보존된 후보 위치를 함께 확인하세요. 부분 매핑이나 생략을 개인정보 부재로 해석하지 않습니다.",
});
register(`nlp_language_outside_profile`, {
  kind: "scope_boundary",
  scopeOnly: false,
  explanation:
    "입력에서 현재 개인정보 문맥 모델이 지원하지 않는 언어를 관측했습니다.",
  nextStep:
    "해당 입력은 지원 범위 밖으로 표시하고 사람이 검토하세요. 형식 탐지만으로 개인정보 부재를 판단하지 않습니다.",
});
register(
  `trusted_policy_transfer_unresolved ai_model_transfer_policy_unresolved`,
  {
    kind: "mixed_provenance",
    scopeOnly: false,
    explanation:
      "업무 정책이 없거나, 목적지·데이터 분류를 해석하지 못해 제공된 정책을 적용하지 못한 상태입니다.",
    nextStep:
      "먼저 목적지·데이터 출처 해석을 확인하고 실제로 부족한 수신·공유 정책 근거를 운영자에게 확인하세요.",
  },
);
registerExtended("definition_evidence_limit", {
  kind: "analyzer_extension",
  scopeOnly: false,
  explanation:
    "검사 결과의 크기 한도 때문에 일부 경로 근거 위치의 표시를 생략했습니다. 탐지 결과와 비활성 노드 가정은 유지합니다.",
  nextStep:
    "표시된 탐지 위치와 원본 워크플로의 경로를 함께 검토하세요. 근거 표시의 생략을 경로 부재로 해석하지 않습니다.",
});
const unknownCause: Cause = {
  kind: "unclassified",
  scopeOnly: false,
  explanation: "이 진단의 해결 조건을 아직 분류하지 않았습니다.",
  nextStep:
    "원래 진단을 검토해 분류 규칙과 검증 사례를 추가하세요. 환경 탓이나 정상 상태로 자동 분류하지 않습니다.",
};
export const classifyCoverageCause = (
  code: string,
  options?: { extended?: boolean; current?: boolean },
): Cause => ({
  ...(code === "code_guard_blocks_normal_path" && options?.current !== false
    ? currentCodeGuardCause
    : (causes.get(code) ??
      (options?.extended !== false ? extendedCauses.get(code) : undefined) ??
      unknownCause)),
});
