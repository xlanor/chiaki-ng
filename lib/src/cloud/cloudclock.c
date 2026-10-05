// SPDX-License-Identifier: LicenseRef-AGPL-3.0-only-OpenSSL

#include <chiaki/cloudclock.h>
#include <chiaki/time.h>

#include <ctype.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define CLOCK_UNSET INT64_MIN

static atomic_llong g_offset_ms = CLOCK_UNSET;

static const char *const sony_host_suffixes[] = {
	"playstation.net", "playstation.com", "sony.com", "gaikai.com",
};

static int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
	y -= m <= 2;
	int64_t era = (y >= 0 ? y : y - 399) / 400;
	unsigned yoe = (unsigned)(y - era * 400);
	unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
	unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	return era * 146097 + (int64_t)doe - 719468;
}

static bool civil_to_ms(int year, int month, int day, int hour, int minute, int second, int64_t *out_ms)
{
	if(year < 1970 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31
		|| hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60)
		return false;
	int64_t days = days_from_civil(year, (unsigned)month, (unsigned)day);
	*out_ms = ((days * 24 + hour) * 60 + minute) * 60000LL + second * 1000LL;
	return true;
}

CHIAKI_EXPORT bool chiaki_cloud_clock_is_sony_host(const char *host, size_t host_len)
{
	if(!host)
		return false;
	for(size_t i = 0; i < sizeof(sony_host_suffixes) / sizeof(sony_host_suffixes[0]); i++)
	{
		const char *suffix = sony_host_suffixes[i];
		size_t suffix_len = strlen(suffix);
		if(host_len < suffix_len)
			continue;
		if(strncasecmp(host + host_len - suffix_len, suffix, suffix_len) != 0)
			continue;
		if(host_len == suffix_len || host[host_len - suffix_len - 1] == '.')
			return true;
	}
	return false;
}

CHIAKI_EXPORT bool chiaki_cloud_clock_parse_http_date(const char *value, int64_t *out_ms)
{
	static const char *const months[] = {
		"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
	};
	if(!value || !out_ms)
		return false;
	char weekday[4] = { 0 }, month_name[4] = { 0 }, zone[4] = { 0 };
	int day, year, hour, minute, second;
	if(sscanf(value, "%3[A-Za-z], %d %3[A-Za-z] %d %d:%d:%d %3[A-Za-z]",
		weekday, &day, month_name, &year, &hour, &minute, &second, zone) != 8)
		return false;
	if(strcasecmp(zone, "GMT") != 0 && strcasecmp(zone, "UTC") != 0)
		return false;
	for(int m = 0; m < 12; m++)
		if(strcasecmp(month_name, months[m]) == 0)
			return civil_to_ms(year, m + 1, day, hour, minute, second, out_ms);
	return false;
}

CHIAKI_EXPORT bool chiaki_cloud_clock_parse_sony_date(const char *value, int64_t *out_ms)
{
	if(!value || !out_ms)
		return false;
	int year, month, day, hour, minute, second, consumed = 0;
	if(sscanf(value, "%4d-%2d-%2dT%2d:%2d:%2d%n", &year, &month, &day, &hour, &minute, &second, &consumed) != 6)
		return false;
	int64_t ms;
	if(!civil_to_ms(year, month, day, hour, minute, second, &ms))
		return false;
	const char *p = value + consumed;
	if(*p == '.')
	{
		p++;
		int64_t fraction = 0;
		int digits = 0;
		while(isdigit((unsigned char)*p))
		{
			if(digits < 3)
			{
				fraction = fraction * 10 + (*p - '0');
				digits++;
			}
			p++;
		}
		if(digits == 0)
			return false;
		while(digits++ < 3)
			fraction *= 10;
		ms += fraction;
	}
	if(*p == 'Z' || *p == 'z')
		p++;
	else if(*p == '+' || *p == '-')
	{
		int sign = *p == '-' ? -1 : 1;
		int offset_hours, offset_minutes = 0, n = 0;
		if(sscanf(p + 1, "%2d%n", &offset_hours, &n) != 1)
			return false;
		p += 1 + n;
		if(*p == ':')
			p++;
		n = 0;
		if(isdigit((unsigned char)*p) && sscanf(p, "%2d%n", &offset_minutes, &n) == 1)
			p += n;
		ms -= sign * ((int64_t)offset_hours * 60 + offset_minutes) * 60000LL;
	}
	else
		return false;
	if(*p)
		return false;
	*out_ms = ms;
	return true;
}

static bool url_host(const char *url, const char **host, size_t *host_len)
{
	const char *p = strstr(url, "://");
	if(!p)
		return false;
	p += 3;
	const char *at = NULL;
	const char *end = p;
	while(*end && *end != '/' && *end != '?' && *end != '#')
	{
		if(*end == '@')
			at = end;
		end++;
	}
	if(at)
		p = at + 1;
	const char *colon = memchr(p, ':', (size_t)(end - p));
	if(colon)
		end = colon;
	*host = p;
	*host_len = (size_t)(end - p);
	return *host_len > 0;
}

CHIAKI_EXPORT void chiaki_cloud_clock_record(int64_t server_ms, uint64_t monotonic_ms)
{
	atomic_store(&g_offset_ms, (long long)(server_ms - (int64_t)monotonic_ms));
}

CHIAKI_EXPORT void chiaki_cloud_clock_record_response(const char *url, const char *headers, size_t headers_size)
{
	if(!url || !headers || !headers_size)
		return;
	const char *host;
	size_t host_len;
	if(!url_host(url, &host, &host_len) || !chiaki_cloud_clock_is_sony_host(host, host_len))
		return;

	int64_t server_ms = 0;
	bool found = false;
	const char *line = headers;
	const char *end = headers + headers_size;
	while(line < end)
	{
		const char *eol = memchr(line, '\n', (size_t)(end - line));
		size_t len = eol ? (size_t)(eol - line) : (size_t)(end - line);
		if(len > 5 && strncasecmp(line, "date:", 5) == 0)
		{
			char value[64];
			size_t start = 5;
			while(start < len && (line[start] == ' ' || line[start] == '\t'))
				start++;
			size_t value_len = len - start;
			while(value_len > 0 && (line[start + value_len - 1] == '\r' || line[start + value_len - 1] == ' '))
				value_len--;
			if(value_len < sizeof(value))
			{
				memcpy(value, line + start, value_len);
				value[value_len] = 0;
				int64_t parsed;
				if(chiaki_cloud_clock_parse_http_date(value, &parsed))
				{
					server_ms = parsed;
					found = true;
				}
			}
		}
		if(!eol)
			break;
		line = eol + 1;
	}
	if(found)
		chiaki_cloud_clock_record(server_ms, chiaki_time_now_monotonic_ms());
}

CHIAKI_EXPORT bool chiaki_cloud_clock_now_at(uint64_t monotonic_ms, int64_t *out_ms)
{
	long long offset = atomic_load(&g_offset_ms);
	if(offset == CLOCK_UNSET)
		return false;
	if(out_ms)
		*out_ms = (int64_t)monotonic_ms + offset;
	return true;
}

CHIAKI_EXPORT bool chiaki_cloud_clock_now_ms(int64_t *out_ms)
{
	return chiaki_cloud_clock_now_at(chiaki_time_now_monotonic_ms(), out_ms);
}

CHIAKI_EXPORT void chiaki_cloud_clock_reset(void)
{
	atomic_store(&g_offset_ms, CLOCK_UNSET);
}

CHIAKI_EXPORT bool chiaki_cloud_is_released(int64_t available_from_ms, int64_t now_ms)
{
	return available_from_ms <= now_ms;
}
