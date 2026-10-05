// SPDX-License-Identifier: LicenseRef-AGPL-3.0-only-OpenSSL

#ifndef CHIAKI_CLOUDCLOCK_H
#define CHIAKI_CLOUDCLOCK_H

#include <chiaki/common.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CHIAKI_CLOUD_RELEASE_DATE_UNKNOWN INT64_MAX

CHIAKI_EXPORT bool chiaki_cloud_clock_is_sony_host(const char *host, size_t host_len);
CHIAKI_EXPORT bool chiaki_cloud_clock_parse_http_date(const char *value, int64_t *out_ms);
CHIAKI_EXPORT bool chiaki_cloud_clock_parse_sony_date(const char *value, int64_t *out_ms);
CHIAKI_EXPORT void chiaki_cloud_clock_record_response(const char *url, const char *headers, size_t headers_size);
CHIAKI_EXPORT void chiaki_cloud_clock_record(int64_t server_ms, uint64_t monotonic_ms);
CHIAKI_EXPORT bool chiaki_cloud_clock_now_ms(int64_t *out_ms);
CHIAKI_EXPORT bool chiaki_cloud_clock_now_at(uint64_t monotonic_ms, int64_t *out_ms);
CHIAKI_EXPORT void chiaki_cloud_clock_reset(void);
CHIAKI_EXPORT bool chiaki_cloud_is_released(int64_t available_from_ms, int64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif // CHIAKI_CLOUDCLOCK_H
