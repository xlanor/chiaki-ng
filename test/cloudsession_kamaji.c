// SPDX-License-Identifier: LicenseRef-AGPL-3.0-only-OpenSSL
//
// Offline tests for the Kamaji resolve helpers. Covers the step 0.5d full-game
// ("*GD") fallback: when a PS Plus title's store container exposes no
// license_type==4 streaming reservation, km_pick_fullgame_id selects the
// full-game digital entitlement (packageType ending "GD"), title-matched first.
// This branch is effectively unreachable with the live catalog (every sampled
// PS4 title carries a streaming reservation), so a synthetic JSON test is the
// only way to pin its behavior.

#include <munit.h>

#include "../lib/src/cloud/cloudsession_internal.h"
#include "../lib/src/cloud/curl_http.h"
#include <chiaki/cloudclock.h>

#include <json-c/json.h>
#include <stdlib.h>
#include <string.h>

static struct json_object *parse(const char *s)
{
	struct json_object *o = json_tokener_parse(s);
	munit_assert_not_null(o);
	return o;
}

// A non-"GD" entitlement is skipped; the *GD one is chosen (packageType-driven).
static MunitResult test_gd_fallback_picks_gd(const MunitParameter p[], void *data)
{
	(void)p; (void)data;
	struct json_object *sku = parse(
		"{\"id\":\"SKU-1\",\"entitlements\":["
		"{\"id\":\"UP9000-CUSA00001_00-DLC0000000000001\",\"packageType\":\"PS4DL\"},"
		"{\"id\":\"UP9000-CUSA12345_00-FULLGAME00000001\",\"packageType\":\"PS4GD\"}"
		"]}");
	char out[128] = "";
	munit_assert_true(km_pick_fullgame_id(sku, false, NULL, out, sizeof(out), NULL));
	munit_assert_string_equal(out, "UP9000-CUSA12345_00-FULLGAME00000001");
	json_object_put(sku);
	return MUNIT_OK;
}

// require_title picks the *GD entitlement whose id contains the title id; a
// non-matching title id finds nothing on that pass, but the relaxed pass takes
// the first *GD regardless (mirrors km_step0_5d_resolve's two-pass loop).
static MunitResult test_gd_fallback_title_match(const MunitParameter p[], void *data)
{
	(void)p; (void)data;
	struct json_object *sku = parse(
		"{\"id\":\"SKU-1\",\"entitlements\":["
		"{\"id\":\"UP9000-CUSA99999_00-OTHERGAME0000001\",\"packageType\":\"PS4GD\"},"
		"{\"id\":\"UP9000-CUSA12345_00-FULLGAME00000001\",\"packageType\":\"PS4GD\"}"
		"]}");
	char out[128] = "";
	munit_assert_true(km_pick_fullgame_id(sku, true, "CUSA12345", out, sizeof(out), NULL));
	munit_assert_string_equal(out, "UP9000-CUSA12345_00-FULLGAME00000001");

	out[0] = '\0';
	munit_assert_false(km_pick_fullgame_id(sku, true, "CUSA00000", out, sizeof(out), NULL));
	munit_assert_string_equal(out, "");

	munit_assert_true(km_pick_fullgame_id(sku, false, "CUSA00000", out, sizeof(out), NULL));
	munit_assert_string_equal(out, "UP9000-CUSA99999_00-OTHERGAME0000001");
	json_object_put(sku);
	return MUNIT_OK;
}

// No *GD entitlement, and a missing entitlements array, both yield no pick (no crash).
static MunitResult test_gd_fallback_none(const MunitParameter p[], void *data)
{
	(void)p; (void)data;
	struct json_object *sku = parse(
		"{\"id\":\"SKU-1\",\"entitlements\":["
		"{\"id\":\"UP9000-CUSA00001_00-DLC0000000000001\",\"packageType\":\"PS4DL\"},"
		"{\"id\":\"UP9000-CUSA00001_00-SEASONPASS000001\",\"packageType\":\"PS4SP\"}"
		"]}");
	char out[128] = "unchanged";
	munit_assert_false(km_pick_fullgame_id(sku, false, NULL, out, sizeof(out), NULL));
	json_object_put(sku);

	struct json_object *empty = parse("{\"id\":\"SKU-2\"}");
	munit_assert_false(km_pick_fullgame_id(empty, false, NULL, out, sizeof(out), NULL));
	json_object_put(empty);
	return MUNIT_OK;
}

static bool always_cancelled(void *user)
{
	(void)user;
	return true;
}

// A cancel that lands before provisioning starts must return CHIAKI_ERR_CANCELED
// without any network activity (the entry poll runs before the DUID/auth pre-flight,
// so this test is fully offline).
static MunitResult test_cancelled_before_start(const MunitParameter p[], void *data)
{
	(void)p; (void)data;
	ChiakiCloudProvisionConfig cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.npsso = "test-npsso";
	cfg.service_type = "psnow";
	cfg.game_identifier = "UP9000-CUSA12345_00-FULLGAME00000001";
	cfg.is_cancelled = always_cancelled;
	ChiakiCloudProvisionResult out;
	munit_assert_int(chiaki_cloud_provision_session(&cfg, &out, NULL), ==, CHIAKI_ERR_CANCELED);
	munit_assert_int(out.err, ==, CHIAKI_ERR_CANCELED);
	chiaki_cloud_provision_result_fini(&out);
	return MUNIT_OK;
}

static MunitResult test_missing_duid_rejected(const MunitParameter p[], void *data)
{
	(void)p; (void)data;
	ChiakiCloudProvisionConfig cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.npsso = "test-npsso";
	cfg.service_type = "psnow";
	ChiakiCloudProvisionResult out;
	munit_assert_int(chiaki_cloud_provision_session(&cfg, &out, NULL), ==, CHIAKI_ERR_INVALID_DATA);
	munit_assert_int(out.err, ==, CHIAKI_ERR_INVALID_DATA);
	chiaki_cloud_provision_result_fini(&out);
	return MUNIT_OK;
}

typedef struct gate_transport_t
{
	int calls;
	const char *headers;
} GateTransport;

static ChiakiErrorCode gate_transport(ChiakiLog *log, const CCHttpRequest *request,
	CCHttpResponse *response, void *user)
{
	(void)log; (void)request;
	GateTransport *t = user;
	memset(response, 0, sizeof(*response));
	t->calls++;
	response->status_code = 200;
	if(t->headers)
	{
		response->headers = strdup(t->headers);
		response->headers_size = strlen(t->headers);
	}
	return CHIAKI_ERR_SUCCESS;
}

static bool cancelled_after_first_call(void *user)
{
	return ((GateTransport *)user)->calls > 0;
}

static ChiakiErrorCode run_gate(GateTransport *t, int64_t available_from_ms, ChiakiCloudProvisionResult *out)
{
	chiaki_cloud_clock_reset();
	cc_http_set_transport(gate_transport, t);
	ChiakiCloudProvisionConfig cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.npsso = "test-npsso";
	cfg.duid = "test-duid";
	cfg.service_type = "pscloud";
	cfg.game_identifier = "UP0082-PPSA35901_00-KHHD1525RMX00000";
	cfg.available_from_ms = available_from_ms;
	cfg.is_cancelled = cancelled_after_first_call;
	cfg.user = t;
	ChiakiErrorCode err = chiaki_cloud_provision_session(&cfg, out, NULL);
	cc_http_set_transport(NULL, NULL);
	chiaki_cloud_clock_reset();
	return err;
}

static const char *const sony_date_headers = "HTTP/1.1 200 OK\r\nDate: Thu, 01 Oct 2026 17:00:00 GMT\r\n\r\n";

static MunitResult test_unreleased_blocked_by_sony_clock(const MunitParameter p[], void *data)
{
	(void)p; (void)data;
	GateTransport t = { 0, sony_date_headers };
	ChiakiCloudProvisionResult out;
	munit_assert_int(run_gate(&t, 1791241200000LL, &out), ==, CHIAKI_ERR_UNKNOWN);
	munit_assert_string_equal(out.error_message, "GAME_NOT_RELEASED");
	munit_assert_int(t.calls, ==, 1);
	chiaki_cloud_provision_result_fini(&out);
	return MUNIT_OK;
}

static MunitResult test_unreleased_blocked_without_sony_time(const MunitParameter p[], void *data)
{
	(void)p; (void)data;
	GateTransport t = { 0, NULL };
	ChiakiCloudProvisionResult out;
	munit_assert_int(run_gate(&t, 1000, &out), ==, CHIAKI_ERR_UNKNOWN);
	munit_assert_string_equal(out.error_message, "GAME_NOT_RELEASED");
	chiaki_cloud_provision_result_fini(&out);
	return MUNIT_OK;
}

static MunitResult test_released_passes_gate(const MunitParameter p[], void *data)
{
	(void)p; (void)data;
	GateTransport t = { 0, sony_date_headers };
	ChiakiCloudProvisionResult out;
	munit_assert_int(run_gate(&t, 1790874000000LL, &out), ==, CHIAKI_ERR_CANCELED);
	munit_assert_null(out.error_message);
	chiaki_cloud_provision_result_fini(&out);

	GateTransport none = { 0, NULL };
	munit_assert_int(run_gate(&none, 0, &out), ==, CHIAKI_ERR_CANCELED);
	chiaki_cloud_provision_result_fini(&out);
	return MUNIT_OK;
}

MunitTest tests_cloudsession_kamaji[] = {
	{ "/missing_duid_rejected", test_missing_duid_rejected, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL },
	{ "/gd_fallback_picks_gd", test_gd_fallback_picks_gd, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL },
	{ "/gd_fallback_title_match", test_gd_fallback_title_match, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL },
	{ "/gd_fallback_none", test_gd_fallback_none, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL },
	{ "/cancelled_before_start", test_cancelled_before_start, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL },
	{ "/unreleased_blocked_by_sony_clock", test_unreleased_blocked_by_sony_clock, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL },
	{ "/unreleased_blocked_without_sony_time", test_unreleased_blocked_without_sony_time, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL },
	{ "/released_passes_gate", test_released_passes_gate, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL },
	{ NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL }
};
