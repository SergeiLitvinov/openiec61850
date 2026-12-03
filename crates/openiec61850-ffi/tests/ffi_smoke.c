#include "openiec61850.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(sizeof(OpenIec61850Bytes) == 2 * sizeof(size_t), "byte span size");
_Static_assert(_Alignof(OpenIec61850Bytes) == _Alignof(size_t), "byte span alignment");
_Static_assert(offsetof(OpenIec61850Bytes, data) == 0, "byte span pointer offset");
_Static_assert(offsetof(OpenIec61850Bytes, length) == sizeof(size_t), "byte span length offset");

static int sv_sample_guards(void) {
  const uint8_t codes[] = {13, 14};
  const uint8_t unknown[] = {13, 0};
  const uint64_t words[] = {UINT64_MAX, UINT64_C(0xffffff)};
  const uint8_t expected[] = {255, 255, 255, 255, 255, 255};
  uint8_t sample[] = {0, 0, 0, 0, 0, 0};
  const uint8_t empty[sizeof(sample)] = {0};
  uint64_t decoded[] = {42, 43};
  const OpenIec61850Bytes layout = {codes, sizeof(codes)};
  const OpenIec61850Bytes invalid_layout = {unknown, sizeof(unknown)};
  const OpenIec61850Bytes wire = {sample, sizeof(sample)};
  const OpenIec61850Bytes truncated = {sample, sizeof(sample) - 1};
  const OpenIec61850Bytes aliased_wire = {(const uint8_t *)decoded, sizeof(sample)};
  const int32_t invalid = OPENIEC61850_STATUS_INVALID_ARGUMENT;
  if (openiec61850_sv_sample_encode(layout, words, 2, sample, sizeof(sample) - 1) != invalid ||
      openiec61850_sv_sample_encode(invalid_layout, words, 2, sample, sizeof(sample)) != invalid ||
      openiec61850_sv_sample_encode(layout, NULL, 2, sample, sizeof(sample)) != invalid ||
      memcmp(sample, empty, sizeof(sample)) != 0) return 120;
  if (openiec61850_sv_sample_decode(layout, truncated, decoded, 2) != invalid ||
      openiec61850_sv_sample_decode(layout, aliased_wire, decoded, 2) != invalid ||
      openiec61850_sv_sample_decode(invalid_layout, wire, decoded, 2) != invalid ||
      decoded[0] != 42 || decoded[1] != 43) return 121;
  if (openiec61850_sv_sample_encode(layout, words, 2, sample, sizeof(sample)) != 0 ||
      memcmp(sample, expected, sizeof(sample)) != 0 ||
      openiec61850_sv_sample_decode(layout, wire, decoded, 2) != 0 ||
      memcmp(decoded, words, sizeof(words)) != 0) return 122;
  return 0;
}

_Static_assert(sizeof(OpenIec61850LogCursor) == 2 * sizeof(OpenIec61850Bytes), "journal cursor ABI");
_Static_assert(sizeof(OpenIec61850LogHistoryAssessment) == 2 * sizeof(uint32_t), "journal status ABI");
_Static_assert(offsetof(OpenIec61850LogHistoryInput, anchor_position) ==
                   2 * sizeof(uint32_t) + 4 * sizeof(OpenIec61850Bytes), "journal source ABI");
_Static_assert(offsetof(OpenIec61850LogQueryInput, entry_count) ==
                   2 * sizeof(uint32_t) + 4 * sizeof(OpenIec61850Bytes), "journal query ABI");

static int journal_recovery_guards(void) {
  OpenIec61850LogHistoryInput input = {0};
  OpenIec61850LogLimits limits = {5, 4, 4096};
  OpenIec61850LogCursor cursor = {0};
  OpenIec61850LogHistoryAssessment history = {123, 456};
  OpenIec61850LogRecovery recovery = {0};
  OpenIec61850LogResumeState *state = NULL;
  OpenIec61850LogQueryInput query = {.scope = 91, .entry_count = 37};
  OpenIec61850LogQuerySelectors selectors = {0};
  const uint8_t name[] = "LD/LLN0.log";
  if (openiec61850_ied_client_begin_recoverable_log(NULL,
          (OpenIec61850Bytes){name, sizeof(name) - 1}, limits, 70) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_ied_client_log_cursor(NULL, 0, 1024, &cursor) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_ied_client_begin_recoverable_log_query(NULL, query, limits, 70) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_ied_client_begin_recoverable_log_selectors(NULL,
          (OpenIec61850LogQuerySelectors){.base = query}, limits, 70) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_log_resume_query(NULL, &query) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_log_resume_query_selectors(NULL, NULL, 0, &selectors) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_ied_client_log_history(NULL, 0, input) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_ied_client_take_log_resume(NULL, 1024, &state) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_ied_client_resume_log(NULL, NULL, input) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_ied_client_abandon_log(NULL) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_log_resume_cursor(NULL, 0, &cursor) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_log_resume_recovery(NULL, &recovery) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_ied_client_log_history_status(NULL, &history) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_log_resume_history_status(NULL, &history) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
      openiec61850_log_resume_destroy(NULL) != OPENIEC61850_STATUS_OK ||
      history.status != 123 || history.reason != 456 || state != NULL ||
      query.scope != 91 || query.entry_count != 37)
    return 131;
  return 0;
}

static int iec_values_smoke(void) {
  const uint8_t quality[] = {0x84, 3, 3, 0xc1, 0x38};
  OpenIec61850QualityValue q = {0};
  if (openiec61850_mms_quality_decode((OpenIec61850Bytes){quality, sizeof(quality)}, 13, &q) != 0 ||
      q.validity != OPENIEC61850_QUALITY_VALIDITY_QUESTIONABLE || q.base_profile != 1 ||
      q.old_data != 1 || q.substituted != 1 || q.test != 1 || q.operator_blocked != 1)
    return 117;
  if (openiec61850_mms_quality_decode((OpenIec61850Bytes){quality, sizeof(quality)}, 14, &q) == 0 || q.bits != 13)
    return 118;
  const uint8_t utc[] = {0x91, 8, 255, 255, 255, 255, 255, 255, 255, 255};
  OpenIec61850UtcValue t = {0}, raw = {0};
  if (openiec61850_mms_utc_decode((OpenIec61850Bytes){utc, sizeof(utc)}, &t) != 0 ||
      t.seconds != UINT32_MAX || t.fraction != UINT32_C(16777215) ||
      t.unix_nanoseconds_floor != UINT64_C(4294967295999999940) ||
      t.subnanosecond_numerator != UINT32_C(6632960) || t.seconds_fit_signed32 != 0 ||
      t.calendar_issues != (OPENIEC61850_UTC_ISSUE_CLOCK_FAILURE | OPENIEC61850_UTC_ISSUE_NOT_SYNCHRONIZED | OPENIEC61850_UTC_ISSUE_ACCURACY_UNSPECIFIED))
    return 119;
  if (openiec61850_utc_time_inspect((OpenIec61850Bytes){utc + 2, 8}, &raw) != 0 ||
      memcmp(raw.raw, t.raw, 8) || raw.fraction != t.fraction || raw.unix_nanoseconds_floor != t.unix_nanoseconds_floor)
    return 120;
  if (openiec61850_utc_time_from_unix(1, 999999999, 0x3f, 1, &t) ||
      t.seconds != 2 || t.fraction || t.time_quality != 0x3f || !t.clock_not_synchronized)
    return 121;
  memcpy(&raw, &t, sizeof(t));
  if (!openiec61850_utc_time_from_unix(UINT32_MAX,999999999,0x3f,1,&t) ||
      memcmp(&raw,&t,sizeof(t))) return 122;
  return 0;
}

static int brcb_history_smoke(void) {
  _Alignas(max_align_t) uint8_t source[16384] = {0};
  _Alignas(max_align_t) uint8_t replacement[16384] = {0};
  OpenIec61850ArenaBrcbHistoryConfig config = {
      .maximum_records = 1, .maximum_record_bytes = 1024,
      .encoding = {.class_ = 2, .maximum_members = 2, .maximum_fields = 32,
                   .maximum_depth = 8, .maximum_nodes = 64, .maximum_value_bytes = 128},
      .seed = UINT64_C(11),
  };
  OpenIec61850ArenaBrcbHistoryLayout layout = {0};
  if (openiec61850_arena_brcb_history_layout(config, &layout) != 0 ||
      layout.bytes > sizeof(source) || layout.alignment > _Alignof(max_align_t)) return 101;
  const OpenIec61850ArenaBrcbHistoryRef original = {source, sizeof(source)};
  const OpenIec61850ArenaBrcbHistoryRef next = {replacement, sizeof(replacement)};
  if (openiec61850_arena_brcb_history_init(original, config) != 0) return 102;
  OpenIec61850ArenaBrcbHistoryInfo info = {0};
  if (openiec61850_arena_brcb_history_inspect(original, &info) != 0 ||
      info.records != 0 || info.capacity != 1 || info.next_entry_id[7] != 11) return 103;
  const uint8_t malformed[] = {0};
  const uint8_t time[6] = {0};
  OpenIec61850ArenaBrcbEntry entry = {{0}};
  if (openiec61850_arena_brcb_history_capture(original,
      (OpenIec61850Bytes){malformed, sizeof(malformed)},
      (OpenIec61850Bytes){time, sizeof(time)}, &entry) != OPENIEC61850_STATUS_MALFORMED_INPUT)
    return 104;
  if (openiec61850_arena_brcb_history_expire(original, UINT64_C(1)) != 0 ||
      openiec61850_arena_brcb_history_expire(original, UINT64_C(0)) !=
          OPENIEC61850_STATUS_INVALID_STATE) return 105;
  config.maximum_records = 2;
  if (openiec61850_arena_brcb_history_layout(config, &layout) != 0 ||
      layout.bytes > sizeof(replacement) ||
      openiec61850_arena_brcb_history_relocate(original, next, 2) != 0) return 106;
  if (openiec61850_arena_brcb_history_inspect(original, &info) !=
      OPENIEC61850_STATUS_INVALID_STATE) return 107;
  memset(source, 0xa5, sizeof(source));
  if (openiec61850_arena_brcb_history_inspect(next, &info) != 0 || info.capacity != 2 ||
      info.next_entry_id[7] != 11) return 108;
  OpenIec61850ArenaBrcbDelivery delivery = {0};
  const OpenIec61850ArenaServerRcbAssociation association = {0};
  const OpenIec61850Bytes no_principal = {NULL, 0};
  const OpenIec61850ArenaServerRcbPolicy policy = {0};
  if (openiec61850_arena_server_queue_brcb_history(NULL, 0, UINT64_C(1), next,
          association, UINT16_C(0x7bc0), &delivery) == 0 ||
      openiec61850_arena_server_dispatch_rcb_history(NULL, 0, UINT64_C(1), NULL, 0,
          next, no_principal, policy) == 0 ||
      openiec61850_arena_server_rcb_history_disconnect(NULL, 0, next, no_principal,
          association, UINT64_C(1)) == 0) return 109;
  if (openiec61850_arena_brcb_history_deinit(next) != 0) return 110;
  _Alignas(max_align_t) uint8_t scheduler[4096] = {0};
  if (openiec61850_arena_brcb_scheduler_layout(2, &layout) != 0 ||
      layout.bytes > sizeof(scheduler) || layout.alignment > _Alignof(max_align_t) ||
      openiec61850_arena_brcb_scheduler_init(scheduler, sizeof(scheduler), 2) != 0) return 111;
  OpenIec61850ArenaBrcbSchedule scheduled = {0};
  if (openiec61850_arena_brcb_scheduler_step(scheduler, sizeof(scheduler), UINT64_C(1),
          NULL, 0, &scheduled) != 0 || scheduled.kind != 0 ||
      openiec61850_arena_brcb_scheduler_deinit(scheduler, sizeof(scheduler)) != 0) return 112;
  OpenIec61850ArenaBrcbCapture captured = {0};
  const OpenIec61850ArenaBrcbCapturePlan plan = {0};
  if (openiec61850_arena_server_rcb_capture_history(NULL, 0, association, UINT64_C(1),
          next, plan, &captured) == 0) return 113;
  const OpenIec61850ArenaEventGroup event_group = {0};
  const OpenIec61850ArenaModelPolicy model_policy = {0};
  if (openiec61850_arena_server_dispatch_named_event_group(NULL, 0, UINT64_C(1),
          NULL, 0, model_policy, event_group, NULL, NULL) == 0) return 115;
  if (openiec61850_arena_server_rcb_history_group_disconnect(NULL, 1,
          no_principal, association, UINT64_C(1)) == 0) return 116;
  OpenIec61850ArenaModelVersion model_version = {0};
  const OpenIec61850ArenaNamedListIdentity definition = {0};
  const OpenIec61850ArenaEventStaging events = {0};
  if (openiec61850_arena_model_enable_versioning(NULL, 0, UINT64_C(1), &model_version) == 0 ||
      openiec61850_arena_server_dispatch_named_buffered_model(NULL, 0, UINT64_C(1), NULL, 0,
          model_policy, NULL, 0, events, definition) == 0 ||
      openiec61850_arena_server_rcb_capture_named_history(NULL, 0, association, UINT64_C(1),
          next, plan, definition, &captured) == 0) return 114;
  if (openiec61850_arena_server_rcb_set_buffering(NULL, 0, 1, UINT64_C(1)) == 0 ||
      openiec61850_arena_server_rcb_capture_buffered_named_history(NULL, 0, UINT64_C(1),
          next, plan, definition, &captured) == 0) return 117;
  const OpenIec61850ArenaBrcbCaptureTarget capture_targets[1] = {{0}};
  OpenIec61850ArenaBrcbCaptureSchedule capture_schedule = {0};
  if (openiec61850_arena_publication_scheduler_capture_brcb(NULL, 0, UINT64_C(1),
          capture_targets, 1, &capture_schedule) == 0) return 118;
  const OpenIec61850ArenaBrcbCaptureGroupConfig atomic_config = {2, 1024};
  if (openiec61850_arena_brcb_capture_group_layout(atomic_config, NULL) == 0 ||
      openiec61850_arena_brcb_capture_group_init(NULL, 0, atomic_config) == 0 ||
      openiec61850_arena_brcb_capture_group(NULL, 0, UINT64_C(1), capture_targets, 1, &captured) == 0 ||
      openiec61850_arena_brcb_capture_group_deinit(NULL, 0) == 0) return 119;
  return 0;
}

_Static_assert(OPENIEC61850_ABI_VERSION_1 == 1, "unexpected ABI version");
_Static_assert(sizeof(OpenIec61850LogRecovery) == 56, "journal recovery ABI size");
_Static_assert(offsetof(OpenIec61850LogRecovery, deadline_ms) == 16,
               "journal recovery deadline ABI offset");
_Static_assert(offsetof(OpenIec61850LogRecovery, accepted_bytes) == 48,
               "journal recovery progress ABI offset");
_Static_assert(sizeof(((OpenIec61850BerTlvResult *)0)->tag_number) == sizeof(uint32_t),
               "tag number must remain 32-bit");

int openiec61850_c_header_smoke(void) {
  const OpenIec61850BerDecoderConfig config = {
      .max_depth = 8,
      .max_value_octets = 4096,
  };
  const uint8_t input[] = {0x04, 0x01, 0xaa};
  uint8_t output[1] = {0};
  OpenIec61850BerTlvResult result = {0};
  OpenIec61850BerDecoder *decoder = NULL;

  if (openiec61850_abi_version() != OPENIEC61850_ABI_VERSION_1) {
    return 1;
  }
  if (openiec61850_ber_decoder_create(config, &decoder) != OPENIEC61850_STATUS_OK) {
    return 2;
  }
  const int32_t status = openiec61850_ber_decode_tlv(
      decoder, input, sizeof(input), output, sizeof(output), &result);
  openiec61850_ber_decoder_destroy(decoder);
  if (status != OPENIEC61850_STATUS_OK) {
    return status;
  }

  const OpenIec61850EthernetConfig ethernet_config = {
      .max_frame_octets = 1522,
      .max_payload_octets = 1500,
  };
  const uint8_t frame[] = {0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00,
                           0x00, 0x00, 0x02, 0x88, 0xb8, 0xaa, 0xbb, 0xcc};
  uint8_t payload[3] = {0};
  OpenIec61850EthernetFrameResult frame_result = {0};
  const int32_t ethernet_status = openiec61850_ethernet_decode_frame(
      ethernet_config, frame, sizeof(frame), payload, sizeof(payload), &frame_result);
  if (ethernet_status != OPENIEC61850_STATUS_OK) {
    return ethernet_status;
  }
  if (frame_result.ether_type != UINT16_C(0x88b8) || frame_result.has_vlan != 0 ||
      frame_result.payload_octets != sizeof(payload) || payload[0] != UINT8_C(0xaa) ||
      payload[1] != UINT8_C(0xbb) || payload[2] != UINT8_C(0xcc)) {
    return 6;
  }

  const OpenIec61850SclConfig scl_config = {
      .compatibility_policy = OPENIEC61850_SCL_POLICY_EXACT,
      .edition = OPENIEC61850_SCL_EDITION_2_2,
      .reserved_0 = {0},
      .max_document_octets = 4096,
      .max_depth = 16,
      .max_attributes = 16,
      .max_name_octets = 128,
      .max_text_octets = 1024,
      .max_ieds = 8,
      .max_substations = 8,
      .max_connected_ap_references = 8,
  };
  const uint8_t scl[] =
      "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" "
      "revision=\"C\" release=\"5\"><Header id=\"station\"/><IED name=\"IED1\"/></SCL>";
  uint8_t header_id[7] = {0};
  OpenIec61850SclValidationResult scl_result = {0};
  const int32_t scl_status = openiec61850_scl_validate_core(
      scl_config, scl, sizeof(scl) - 1, header_id, sizeof(header_id), &scl_result);
  if (scl_status != OPENIEC61850_STATUS_OK) {
    return scl_status;
  }
  if (scl_result.fingerprint != OPENIEC61850_SCL_FINGERPRINT_EDITION_2_2 ||
      scl_result.diagnostic != OPENIEC61850_SCL_DIAGNOSTIC_NONE ||
      scl_result.header_id_octets != sizeof(header_id) || scl_result.ied_count != 1 ||
      header_id[0] != UINT8_C('s') || header_id[6] != UINT8_C('n')) {
    return 7;
  }

  const OpenIec61850MmsConfig mms_config = {.max_pdu_octets = 64};
  const OpenIec61850MmsRequest mms_request = {
      .invoke_id = 9,
      .service = OPENIEC61850_MMS_SERVICE_STATUS,
      .extended_derivation = 1,
      .reserved_0 = {0},
  };
  uint8_t mms_pdu[32] = {0};
  OpenIec61850MmsRequestResult mms_result = {0};
  const int32_t mms_encode_status = openiec61850_mms_encode_request(
      mms_config, mms_request, mms_pdu, sizeof(mms_pdu), &mms_result);
  if (mms_encode_status != OPENIEC61850_STATUS_OK) {
    return mms_encode_status;
  }
  const size_t mms_pdu_octets = mms_result.encoded_octets;
  const int32_t mms_decode_status =
      openiec61850_mms_decode_request(mms_config, mms_pdu, mms_pdu_octets, &mms_result);
  if (mms_decode_status != OPENIEC61850_STATUS_OK) {
    return mms_decode_status;
  }
  if (mms_result.request.invoke_id != UINT32_C(9) ||
      mms_result.request.service != OPENIEC61850_MMS_SERVICE_STATUS ||
      mms_result.request.extended_derivation != UINT8_C(1) ||
      mms_result.encoded_octets != mms_pdu_octets) {
    return 8;
  }

  const OpenIec61850ServerConfig server_config = {
      .max_pdu_octets = 256,
      .local_detail_called = 65000,
      .max_outstanding_calling = 2,
      .max_outstanding_called = 1,
      .max_nesting_level = 8,
      .version = 1,
      .has_local_detail_called = 1,
      .has_max_nesting_level = 1,
      .parameter_cbb_unused_bits = 4,
      .services_supported_unused_bits = 4,
      .reserved_0 = {0},
  };
  const uint8_t server_bits[] = {0xf0};
  OpenIec61850Server *server = NULL;
  const int32_t server_create_status =
      openiec61850_server_create(server_config, server_bits, sizeof(server_bits), server_bits,
                                 sizeof(server_bits), &server);
  if (server_create_status != OPENIEC61850_STATUS_OK) {
    return server_create_status;
  }
  const uint8_t initiate_request[] = {
      0xa8, 0x16, 0x81, 0x01, 0x04, 0x82, 0x01, 0x03, 0x83, 0x01, 0x0c, 0xa4,
      0x0b, 0x80, 0x01, 0x01, 0x81, 0x02, 0x04, 0xc0, 0x82, 0x02, 0x04, 0xf0,
  };
  uint8_t initiate_response[64] = {0};
  OpenIec61850ServerResult server_result = {0};
  const int32_t server_accept_status = openiec61850_server_accept_initiate(
      server, initiate_request, sizeof(initiate_request), initiate_response,
      sizeof(initiate_response), &server_result);
  if (server_accept_status != OPENIEC61850_STATUS_OK ||
      server_result.state != OPENIEC61850_SERVER_STATE_ASSOCIATED ||
      server_result.output_octets == 0) {
    openiec61850_server_destroy(server);
    return 9;
  }
  if (openiec61850_server_close(server) != OPENIEC61850_STATUS_OK) {
    openiec61850_server_destroy(server);
    return 10;
  }
  openiec61850_server_destroy(server);
  const int journal_status = journal_recovery_guards();
  if (journal_status)
    return journal_status;
  const int scalar_status = iec_values_smoke();
  if (scalar_status)
    return scalar_status;
  const int sv_status = sv_sample_guards();
  return sv_status ? sv_status : brcb_history_smoke();
}

#ifdef OPENIEC61850_SMOKE_MAIN
int main(void) {
  return openiec61850_c_header_smoke();
}
#endif
