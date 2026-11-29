/*
 * catchcache.h -- shared verified DNS-catcher cache format (/dev_hdd0/openpak/catchlist.dat).
 *
 * Written atomically by the PS3 Patcher app after verifying the OpenPak signed ceiling
 * (Ed25519 + version rollback check) and filtering the ps3 network profile against it.
 * Read by the VSH boot plugin (openpak_ca.sprx) and future game-side resolver stubs.
 *
 * Freestanding C: no libc, no allocation, endian-independent.
 *
 * Format (plain ASCII lines, LF terminated):
 *   # openpak-ps3-catchlist
 *   format=1
 *   version=18
 *   fetched=1794344630
 *   source=fetched
 *   ip=145.241.199.19
 *   family playstation.com
 *   family playstation.net
 *   exact foo.playstation.net
 *   never b0.ww.np.dl.playstation.net
 *   checksum=a1b2c3d4
 *
 * checksum is the 32-bit FNV-1a hash of all bytes preceding the "checksum=" line.
 * Any truncation, corruption, invalid entry, empty catchable set, or version < min_version
 * causes catchcache_parse() to fail so callers safely retain their prior/fallback list.
 */
#ifndef OPENPAK_CATCHCACHE_H
#define OPENPAK_CATCHCACHE_H

#include "catcher.h"

#define CATCHCACHE_PATH     "/dev_hdd0/openpak/catchlist.dat"
#define CATCHCACHE_MAX_SIZE 8192
#define CATCHCACHE_FORMAT   1

typedef struct {
	int version;                 /* signed ceiling version (> 0) */
	unsigned long long fetched;  /* unix epoch seconds when fetched (0 = never / bundled / compiled) */
	char source[16];             /* "fetched" | "bundled" | "compiled" */
	unsigned int checksum;       /* FNV-1a 32-bit of serialized payload before checksum line */
	catcher_list list;           /* box IPv4 + family/exact/never rules */
} catchcache_t;

static __inline__ unsigned int catchcache_fnv1a32(const char *data, int len)
{
	unsigned int h = 2166136261u;
	int i;
	for (i = 0; i < len; i++) {
		h ^= (unsigned char)data[i];
		h *= 16777619u;
	}
	return h;
}

static __inline__ int cc_streq(const char *a, int alen, const char *b)
{
	int i = 0;
	while (b[i]) {
		if (i >= alen || a[i] != b[i]) return 0;
		i++;
	}
	return i == alen;
}

static __inline__ int cc_starts(const char *s, int len, const char *pfx, int *plen)
{
	int i = 0;
	while (pfx[i]) {
		if (i >= len || s[i] != pfx[i]) return 0;
		i++;
	}
	*plen = i;
	return 1;
}

static __inline__ int cc_parse_u64(const char *s, int len, unsigned long long *out)
{
	unsigned long long v = 0;
	int i;
	if (len <= 0 || len > 20) return 0;
	for (i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9') return 0;
		if (v > (18446744073709551615ULL - (unsigned long long)(s[i] - '0')) / 10ULL) return 0;
		v = v * 10ULL + (unsigned long long)(s[i] - '0');
	}
	*out = v;
	return 1;
}

static __inline__ int cc_parse_hex32(const char *s, int len, unsigned int *out)
{
	unsigned int v = 0;
	int i;
	if (len != 8) return 0;
	for (i = 0; i < 8; i++) {
		int c = (unsigned char)s[i];
		unsigned int d;
		if (c >= '0' && c <= '9') d = (unsigned int)(c - '0');
		else if (c >= 'a' && c <= 'f') d = (unsigned int)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F') d = (unsigned int)(c - 'A' + 10);
		else return 0;
		v = (v << 4) | d;
	}
	*out = v;
	return 1;
}

static __inline__ int cc_parse_ip(const char *s, int len, unsigned char ip[4])
{
	int i = 0, part = 0;
	for (part = 0; part < 4; part++) {
		int v = 0, digits = 0;
		while (i < len && s[i] >= '0' && s[i] <= '9') {
			v = v * 10 + (s[i] - '0');
			digits++;
			if (digits > 3 || v > 255) return 0;
			i++;
		}
		if (digits == 0) return 0;
		ip[part] = (unsigned char)v;
		if (part < 3) {
			if (i >= len || s[i] != '.') return 0;
			i++;
		}
	}
	if (i != len) return 0;
	if (ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0) return 0;
	return 1;
}

static __inline__ int cc_append_str(char *buf, int cap, int pos, const char *s)
{
	while (*s) {
		if (pos >= cap) return -1;
		buf[pos++] = *s++;
	}
	return pos;
}

static __inline__ int cc_append_u64(char *buf, int cap, int pos, unsigned long long v)
{
	char tmp[24];
	int k = 0;
	if (v == 0) tmp[k++] = '0';
	while (v) { tmp[k++] = (char)('0' + (v % 10ULL)); v /= 10ULL; }
	while (k) {
		if (pos >= cap) return -1;
		buf[pos++] = tmp[--k];
	}
	return pos;
}

static __inline__ int cc_append_hex32(char *buf, int cap, int pos, unsigned int v)
{
	static const char hex[] = "0123456789abcdef";
	int i;
	if (pos + 8 > cap) return -1;
	for (i = 7; i >= 0; i--)
		buf[pos++] = hex[(v >> (i * 4)) & 15u];
	return pos;
}

/* Serializes c into buf (at most cap bytes, NUL-terminated). Returns byte length (> 0) or 0 on error. */
static __inline__ int catchcache_serialize(const catchcache_t *c, char *buf, int cap)
{
	int p = 0, i;
	unsigned int sum;
	if (!c || !buf || cap < 128) return 0;
	if (c->version <= 0 || catcher_family_count(&c->list) <= 0) return 0;
	if (c->list.ip[0] == 0 && c->list.ip[1] == 0 && c->list.ip[2] == 0 && c->list.ip[3] == 0) return 0;
	if (!c->source[0]) return 0;

	p = cc_append_str(buf, cap - 1, p, "# openpak-ps3-catchlist\nformat=1\nversion=");
	if (p < 0) return 0;
	p = cc_append_u64(buf, cap - 1, p, (unsigned long long)c->version);
	if (p < 0) return 0;
	p = cc_append_str(buf, cap - 1, p, "\nfetched=");
	if (p < 0) return 0;
	p = cc_append_u64(buf, cap - 1, p, c->fetched);
	if (p < 0) return 0;
	p = cc_append_str(buf, cap - 1, p, "\nsource=");
	if (p < 0) return 0;
	p = cc_append_str(buf, cap - 1, p, c->source);
	if (p < 0) return 0;
	p = cc_append_str(buf, cap - 1, p, "\nip=");
	if (p < 0) return 0;
	for (i = 0; i < 4; i++) {
		if (i > 0) {
			if (p >= cap - 1) return 0;
			buf[p++] = '.';
		}
		p = cc_append_u64(buf, cap - 1, p, (unsigned long long)c->list.ip[i]);
		if (p < 0) return 0;
	}
	if (p >= cap - 1) return 0;
	buf[p++] = '\n';

	for (i = 0; i < c->list.n; i++) {
		const char *tag = (c->list.kind[i] == CATCHER_FAMILY) ? "family "
				: (c->list.kind[i] == CATCHER_EXACT)  ? "exact "
				: (c->list.kind[i] == CATCHER_NEVER)  ? "never "
				: (const char *)0;
		if (!tag) return 0;
		p = cc_append_str(buf, cap - 1, p, tag);
		if (p < 0) return 0;
		p = cc_append_str(buf, cap - 1, p, c->list.name[i]);
		if (p < 0) return 0;
		if (p >= cap - 1) return 0;
		buf[p++] = '\n';
	}

	sum = catchcache_fnv1a32(buf, p);
	p = cc_append_str(buf, cap - 1, p, "checksum=");
	if (p < 0) return 0;
	p = cc_append_hex32(buf, cap - 1, p, sum);
	if (p < 0) return 0;
	if (p >= cap - 1) return 0;
	buf[p++] = '\n';
	buf[p] = '\0';
	return p;
}

/* Parses and validates a catchlist.dat buffer. Returns 1 on success, 0 on any error. */
static __inline__ int catchcache_parse(const char *buf, int len, int min_version, catchcache_t *out)
{
	int pos = 0, got_fmt = 0, got_ver = 0, got_src = 0, got_ip = 0, got_sum = 0;
	unsigned int expected_sum = 0;
	int i;
	unsigned char *z = (unsigned char *)out;

	if (!out) return 0;
	for (i = 0; i < (int)sizeof(*out); i++) z[i] = 0;
	if (!buf || len <= 0 || len > CATCHCACHE_MAX_SIZE) return 0;

	while (pos < len) {
		int line_start = pos, line_end, l;
		int pl = 0;
		while (pos < len && buf[pos] != '\n') pos++;
		line_end = pos;
		if (pos < len && buf[pos] == '\n') pos++;
		while (line_end > line_start && buf[line_end - 1] == '\r') line_end--;
		l = line_end - line_start;
		if (l == 0 || buf[line_start] == '#') continue;

		/* Nothing meaningful may follow the checksum line. */
		if (got_sum) goto fail;

		if (cc_starts(buf + line_start, l, "format=", &pl)) {
			unsigned long long v = 0;
			if (!cc_parse_u64(buf + line_start + pl, l - pl, &v) || v != CATCHCACHE_FORMAT) goto fail;
			got_fmt = 1;
		} else if (cc_starts(buf + line_start, l, "version=", &pl)) {
			unsigned long long v = 0;
			if (!cc_parse_u64(buf + line_start + pl, l - pl, &v) || v == 0 || v > 1000000000ULL) goto fail;
			out->version = (int)v;
			got_ver = 1;
		} else if (cc_starts(buf + line_start, l, "fetched=", &pl)) {
			unsigned long long v = 0;
			if (!cc_parse_u64(buf + line_start + pl, l - pl, &v)) goto fail;
			out->fetched = v;
		} else if (cc_starts(buf + line_start, l, "source=", &pl)) {
			const char *s = buf + line_start + pl;
			int sl = l - pl;
			if (!(cc_streq(s, sl, "fetched") || cc_streq(s, sl, "bundled") || cc_streq(s, sl, "compiled")))
				goto fail;
			for (i = 0; i < sl && i < (int)sizeof(out->source) - 1; i++) out->source[i] = s[i];
			out->source[i] = '\0';
			got_src = 1;
		} else if (cc_starts(buf + line_start, l, "ip=", &pl)) {
			if (!cc_parse_ip(buf + line_start + pl, l - pl, out->list.ip)) goto fail;
			got_ip = 1;
		} else if (cc_starts(buf + line_start, l, "family ", &pl)) {
			if (!catcher_add(&out->list, CATCHER_FAMILY, buf + line_start + pl, l - pl)) goto fail;
		} else if (cc_starts(buf + line_start, l, "exact ", &pl)) {
			if (!catcher_add(&out->list, CATCHER_EXACT, buf + line_start + pl, l - pl)) goto fail;
		} else if (cc_starts(buf + line_start, l, "never ", &pl)) {
			if (!catcher_add(&out->list, CATCHER_NEVER, buf + line_start + pl, l - pl)) goto fail;
		} else if (cc_starts(buf + line_start, l, "checksum=", &pl)) {
			unsigned int got = 0;
			if (!cc_parse_hex32(buf + line_start + pl, l - pl, &got)) goto fail;
			expected_sum = catchcache_fnv1a32(buf, line_start);
			if (got != expected_sum) goto fail;
			out->checksum = got;
			got_sum = 1;
		} else {
			goto fail;
		}
	}

	if (!got_fmt || !got_ver || !got_src || !got_ip || !got_sum) goto fail;
	if (out->version < min_version) goto fail;
	if (catcher_family_count(&out->list) <= 0) goto fail;
	return 1;

fail:
	for (i = 0; i < (int)sizeof(*out); i++) z[i] = 0;
	return 0;
}

#endif
