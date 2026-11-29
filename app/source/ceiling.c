/*
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * ceiling.c -- on-console signed redirect ceiling verification, PS3 profile filtering,
 * rollback protection, verified cache serialization, 6h/reconnect refresh cadence,
 * and status formatting.
 */
#include "ceiling.h"
#include "ed25519.h"
#include "catchlist.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define OPENPAK_PLATFORM "ps3"
#define JSON_MAX_DEPTH   32

/* Production pinned public key (docs/signed-ceiling.md). Stored as a list so a successor
 * key can be added before the current one is retired. */
static const op_pinned_key production_keys[] = {
	{
		"36e8bcdd93c2c1a1d7e5d87bbba05a7a4f97882131cf6878f1c053a25a377fe4",
		{
			0x0f, 0xd2, 0xa2, 0x66, 0x08, 0x68, 0xe5, 0x3d,
			0x20, 0xfc, 0x81, 0x1e, 0x3f, 0x15, 0x71, 0x0c,
			0xb1, 0xad, 0x15, 0x7b, 0xa7, 0xda, 0x80, 0x19,
			0xf7, 0xa5, 0x9e, 0x8a, 0xd6, 0x04, 0xd8, 0x7c,
		},
	},
};

const op_pinned_key *op_ceiling_keys = production_keys;
int op_ceiling_key_count = (int)(sizeof(production_keys) / sizeof(production_keys[0]));

const char *op_data_dir = "/dev_hdd0/openpak";
const char *op_bundle_dir = "/dev_hdd0/game/OPNP00001/USRDIR";

static bool set_err(char *err, int errlen, const char *fmt, ...)
{
	va_list ap;
	if (!err || errlen <= 0) return false;
	va_start(ap, fmt);
	vsnprintf(err, (size_t)errlen, fmt, ap);
	va_end(ap);
	return false;
}

static bool ascii_streq_ci(const char *a, const char *b)
{
	while (*a && *b) {
		int ca = (*a >= 'A' && *a <= 'Z') ? (*a + 32) : (unsigned char)*a;
		int cb = (*b >= 'A' && *b <= 'Z') ? (*b + 32) : (unsigned char)*b;
		if (ca != cb) return false;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static void data_path(char *out, size_t cap, const char *name)
{
	snprintf(out, cap, "%s/%s", op_data_dir, name);
}

static void bundle_path(char *out, size_t cap, const char *name)
{
	snprintf(out, cap, "%s/%s", op_bundle_dir, name);
}

/* ---- portable file I/O ------------------------------------------------------------------ */

char *op_read_file(const char *path, size_t max, size_t *len_out)
{
	FILE *f;
	long len;
	char *buf;
	size_t got;

	if (len_out) *len_out = 0;
	if (!path) return NULL;
	f = fopen(path, "rb");
	if (!f) return NULL;
	if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
	len = ftell(f);
	if (len < 0 || (size_t)len > max) { fclose(f); return NULL; }
	if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
	buf = malloc((size_t)len + 1);
	if (!buf) { fclose(f); return NULL; }
	got = len ? fread(buf, 1, (size_t)len, f) : 0;
	fclose(f);
	if (got != (size_t)len) { free(buf); return NULL; }
	buf[got] = '\0';
	if (len_out) *len_out = got;
	return buf;
}

bool op_write_file_atomic(const char *path, const void *data, size_t len,
			  char *err, int errlen)
{
	char tmp[360];
	FILE *f;
	bool ok;
	size_t check_len = 0;
	char *check;

	if (!path || (!data && len > 0))
		return set_err(err, errlen, "invalid write arguments");
	mkdir(op_data_dir, 0777);
	snprintf(tmp, sizeof(tmp), "%s.opnew", path);
	remove(tmp);
	f = fopen(tmp, "wb");
	if (!f) return set_err(err, errlen, "cannot open %s for writing", tmp);
	ok = (len == 0) || (fwrite(data, 1, len, f) == len);
	ok = (fflush(f) == 0) && ok;
	if (fclose(f) != 0) ok = false;
	if (!ok) {
		remove(tmp);
		return set_err(err, errlen, "write failed for %s", tmp);
	}
	check = op_read_file(tmp, len + 1, &check_len);
	ok = check && check_len == len && (len == 0 || memcmp(check, data, len) == 0);
	free(check);
	if (!ok) {
		remove(tmp);
		return set_err(err, errlen, "read-back verify failed for %s", tmp);
	}
	if (rename(tmp, path) != 0) {
		remove(path);
		if (rename(tmp, path) != 0) {
			remove(tmp);
			return set_err(err, errlen, "rename %s -> %s failed", tmp, path);
		}
	}
	return true;
}

/* ---- base64 ----------------------------------------------------------------------------- */

static int b64val(int c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

/* Standard base64 with strict padding. Caller frees returned buffer. */
static uint8_t *b64decode(const char *s, size_t *out_len)
{
	size_t n, i, o = 0;
	uint8_t *out;

	if (!s || !out_len) return NULL;
	n = strlen(s);
	if (n == 0 || (n % 4) != 0) return NULL;
	out = malloc((n / 4) * 3 + 1);
	if (!out) return NULL;
	for (i = 0; i < n; i += 4) {
		int v[4], k;
		for (k = 0; k < 4; k++) {
			if (s[i + k] == '=' && i + 4 == n && k >= 2) v[k] = -2;
			else if ((v[k] = b64val((unsigned char)s[i + k])) < 0) { free(out); return NULL; }
		}
		if (v[2] == -2 && v[3] != -2) { free(out); return NULL; }
		if (v[2] == -2 && (v[1] & 0x0f) != 0) { free(out); return NULL; }
		if (v[3] == -2 && v[2] != -2 && (v[2] & 0x03) != 0) { free(out); return NULL; }
		out[o++] = (uint8_t)((v[0] << 2) | (v[1] >> 4));
		if (v[2] != -2) out[o++] = (uint8_t)(((v[1] & 15) << 4) | (v[2] >> 2));
		if (v[3] != -2) out[o++] = (uint8_t)(((v[2] & 3) << 6) | v[3]);
	}
	out[o] = 0;
	*out_len = o;
	return out;
}

/* ---- family & hostname rules ------------------------------------------------------------ */

bool op_family_valid(const char *f)
{
	size_t n;
	int labels = 0;
	const char *p;

	if (!f) return false;
	n = strlen(f);
	if (n < 4 || n >= OP_FAMILY_MAX || f[0] != '.') return false;
	p = f + 1;
	while (*p) {
		const char *e = strchr(p, '.');
		size_t len = e ? (size_t)(e - p) : strlen(p);
		size_t i;
		if (len == 0 || len > 63 || p[0] == '-' || p[len - 1] == '-') return false;
		for (i = 0; i < len; i++) {
			char c = p[i];
			if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
		}
		labels++;
		p += len + (e ? 1 : 0);
		if (e && !*p) return false;   /* trailing dot */
	}
	return labels >= 2;
}

static bool hostname_valid(const char *h)
{
	size_t n, i;
	if (!h) return false;
	n = strlen(h);
	if (n == 0 || n >= CATCHER_LEN || h[0] == '.' || h[n - 1] == '.') return false;
	for (i = 0; i < n; i++) {
		char c = h[i];
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) return false;
		if (c == '.' && h[i + 1] == '.') return false;
	}
	return true;
}

static bool ipv4_parse(const char *s, unsigned char ip[4])
{
	int parts;
	if (!s) return false;
	for (parts = 0; parts < 4; parts++) {
		int v = 0, digits = 0;
		while (*s >= '0' && *s <= '9' && digits < 4) {
			v = v * 10 + (*s++ - '0');
			digits++;
		}
		if (digits == 0 || digits > 3 || v > 255) return false;
		ip[parts] = (unsigned char)v;
		if (parts < 3 && *s++ != '.') return false;
	}
	if (*s != '\0') return false;
	return !(ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0);
}

bool op_ceiling_covers(const op_ceiling *c, const char *name)
{
	size_t nl;
	int i;
	if (!c || !name || !name[0]) return false;
	nl = strlen(name);
	for (i = 0; i < c->count; i++) {
		const char *f = c->families[i];   /* ".playstation.net" */
		size_t fl = strlen(f);
		if (strcmp(name, f + 1) == 0) return true;                     /* apex */
		if (nl >= fl && strcmp(name + nl - fl, f) == 0) return true;   /* subdomain or same family */
	}
	return false;
}

/* ---- minimal strict streaming JSON parser ----------------------------------------------- */

typedef struct {
	const char *s;
	size_t len;
	size_t pos;
} js_cur;

static void js_ws(js_cur *j)
{
	while (j->pos < j->len) {
		char c = j->s[j->pos];
		if (c == ' ' || c == '\t' || c == '\r' || c == '\n') j->pos++;
		else break;
	}
}

static bool js_peek(js_cur *j, char *out)
{
	js_ws(j);
	if (j->pos >= j->len) return false;
	*out = j->s[j->pos];
	return true;
}

static bool js_expect(js_cur *j, char want)
{
	js_ws(j);
	if (j->pos >= j->len || j->s[j->pos] != want) return false;
	j->pos++;
	return true;
}

static int hex_digit(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/* Reads a JSON string into a caller buffer (or skips it if out == NULL).
 * If alloc_out != NULL, allocates an exact buffer for large strings (like base64 payload). */
static bool js_read_string_ex(js_cur *j, char *out, size_t cap, char **alloc_out, size_t *out_len)
{
	size_t start_pos, n = 0;
	char *buf = out;
	size_t bcap = cap;

	if (alloc_out) *alloc_out = NULL;
	if (out_len) *out_len = 0;
	if (!js_expect(j, '"')) return false;
	start_pos = j->pos;

	if (alloc_out) {
		/* Upper bound on decoded length is the remaining raw length until closing quote. */
		size_t scan = j->pos;
		while (scan < j->len && j->s[scan] != '"') {
			if (j->s[scan] == '\\') {
				scan++;
				if (scan >= j->len) return false;
			}
			scan++;
		}
		if (scan >= j->len) return false;
		bcap = (scan - start_pos) + 1;
		buf = malloc(bcap);
		if (!buf) return false;
	}

	while (j->pos < j->len) {
		unsigned char c = (unsigned char)j->s[j->pos++];
		if (c == '"') {
			if (buf) buf[n] = '\0';
			if (alloc_out) *alloc_out = buf;
			if (out_len) *out_len = n;
			return true;
		}
		if (c < 0x20) goto fail;   /* unescaped control char */
		if (c == '\\') {
			char e;
			if (j->pos >= j->len) goto fail;
			e = j->s[j->pos++];
			switch (e) {
			case '"': case '\\': case '/': c = (unsigned char)e; break;
			case 'b': c = '\b'; break;
			case 'f': c = '\f'; break;
			case 'n': c = '\n'; break;
			case 'r': c = '\r'; break;
			case 't': c = '\t'; break;
			case 'u': {
				int d0, d1, d2, d3;
				unsigned cp;
				if (j->pos + 4 > j->len) goto fail;
				d0 = hex_digit(j->s[j->pos]);
				d1 = hex_digit(j->s[j->pos + 1]);
				d2 = hex_digit(j->s[j->pos + 2]);
				d3 = hex_digit(j->s[j->pos + 3]);
				if (d0 < 0 || d1 < 0 || d2 < 0 || d3 < 0) goto fail;
				j->pos += 4;
				cp = (unsigned)((d0 << 12) | (d1 << 8) | (d2 << 4) | d3);
				if (cp < 0x80) {
					c = (unsigned char)cp;
				} else if (cp < 0x800) {
					if (buf) {
						if (n + 2 >= bcap) goto fail;
						buf[n++] = (char)(0xc0 | (cp >> 6));
						buf[n++] = (char)(0x80 | (cp & 0x3f));
					} else {
						n += 2;
					}
					continue;
				} else {
					if (buf) {
						if (n + 3 >= bcap) goto fail;
						buf[n++] = (char)(0xe0 | (cp >> 12));
						buf[n++] = (char)(0x80 | ((cp >> 6) & 0x3f));
						buf[n++] = (char)(0x80 | (cp & 0x3f));
					} else {
						n += 3;
					}
					continue;
				}
				break;
			}
			default:
				goto fail;
			}
		}
		if (buf) {
			if (n + 1 >= bcap) goto fail;
			buf[n++] = (char)c;
		} else {
			n++;
		}
	}

fail:
	if (alloc_out) free(buf);
	return false;
}

static bool js_read_string(js_cur *j, char *out, size_t cap)
{
	return js_read_string_ex(j, out, cap, NULL, NULL);
}

static bool js_read_int64(js_cur *j, long long *out)
{
	bool neg = false;
	unsigned long long v = 0;
	int digits = 0;

	js_ws(j);
	if (j->pos >= j->len) return false;
	if (j->s[j->pos] == '-') { neg = true; j->pos++; }
	if (j->pos >= j->len || j->s[j->pos] < '0' || j->s[j->pos] > '9') return false;
	if (j->s[j->pos] == '0' && j->pos + 1 < j->len && j->s[j->pos + 1] >= '0' && j->s[j->pos + 1] <= '9')
		return false;   /* leading zero not allowed in JSON */
	while (j->pos < j->len && j->s[j->pos] >= '0' && j->s[j->pos] <= '9') {
		unsigned d = (unsigned)(j->s[j->pos++] - '0');
		if (v > (9223372036854775807ULL - d) / 10ULL) return false;
		v = v * 10ULL + d;
		digits++;
	}
	if (digits == 0) return false;
	/* Must not be followed by decimal point or exponent for an integer field. */
	if (j->pos < j->len && (j->s[j->pos] == '.' || j->s[j->pos] == 'e' || j->s[j->pos] == 'E'))
		return false;
	*out = neg ? -(long long)v : (long long)v;
	return true;
}

static bool js_skip_number(js_cur *j)
{
	js_ws(j);
	if (j->pos < j->len && j->s[j->pos] == '-') j->pos++;
	if (j->pos >= j->len || j->s[j->pos] < '0' || j->s[j->pos] > '9') return false;
	if (j->s[j->pos] == '0') {
		j->pos++;
	} else {
		while (j->pos < j->len && j->s[j->pos] >= '0' && j->s[j->pos] <= '9') j->pos++;
	}
	if (j->pos < j->len && j->s[j->pos] == '.') {
		j->pos++;
		if (j->pos >= j->len || j->s[j->pos] < '0' || j->s[j->pos] > '9') return false;
		while (j->pos < j->len && j->s[j->pos] >= '0' && j->s[j->pos] <= '9') j->pos++;
	}
	if (j->pos < j->len && (j->s[j->pos] == 'e' || j->s[j->pos] == 'E')) {
		j->pos++;
		if (j->pos < j->len && (j->s[j->pos] == '+' || j->s[j->pos] == '-')) j->pos++;
		if (j->pos >= j->len || j->s[j->pos] < '0' || j->s[j->pos] > '9') return false;
		while (j->pos < j->len && j->s[j->pos] >= '0' && j->s[j->pos] <= '9') j->pos++;
	}
	return true;
}

static bool js_skip_value(js_cur *j, int depth)
{
	char c;
	if (depth > JSON_MAX_DEPTH) return false;
	if (!js_peek(j, &c)) return false;
	if (c == '"') return js_read_string_ex(j, NULL, 0, NULL, NULL);
	if (c == '{') {
		j->pos++;
		if (!js_peek(j, &c)) return false;
		if (c == '}') { j->pos++; return true; }
		for (;;) {
			if (!js_read_string_ex(j, NULL, 0, NULL, NULL)) return false;
			if (!js_expect(j, ':')) return false;
			if (!js_skip_value(j, depth + 1)) return false;
			if (!js_peek(j, &c)) return false;
			if (c == '}') { j->pos++; return true; }
			if (c != ',') return false;
			j->pos++;
		}
	}
	if (c == '[') {
		j->pos++;
		if (!js_peek(j, &c)) return false;
		if (c == ']') { j->pos++; return true; }
		for (;;) {
			if (!js_skip_value(j, depth + 1)) return false;
			if (!js_peek(j, &c)) return false;
			if (c == ']') { j->pos++; return true; }
			if (c != ',') return false;
			j->pos++;
		}
	}
	if (c == 't') {
		if (j->pos + 4 <= j->len && memcmp(j->s + j->pos, "true", 4) == 0) { j->pos += 4; return true; }
		return false;
	}
	if (c == 'f') {
		if (j->pos + 5 <= j->len && memcmp(j->s + j->pos, "false", 5) == 0) { j->pos += 5; return true; }
		return false;
	}
	if (c == 'n') {
		if (j->pos + 4 <= j->len && memcmp(j->s + j->pos, "null", 4) == 0) { j->pos += 4; return true; }
		return false;
	}
	return js_skip_number(j);
}

static bool js_eof(js_cur *j)
{
	js_ws(j);
	return j->pos == j->len;
}

/* ---- signed ceiling verification -------------------------------------------------------- */

typedef struct {
	char keyid[80];
	char sig[128];
} env_sig;

#define MAX_ENV_SIGS 8

static bool parse_sig_obj(js_cur *j, env_sig *out, bool *valid_obj)
{
	char c, key[64];
	bool has_kid = false, has_sig = false;

	*valid_obj = false;
	memset(out, 0, sizeof(*out));
	if (!js_peek(j, &c)) return false;
	if (c != '{') return js_skip_value(j, 1);
	j->pos++;
	if (!js_peek(j, &c)) return false;
	if (c == '}') { j->pos++; return true; }
	for (;;) {
		if (!js_read_string(j, key, sizeof(key))) return false;
		if (!js_expect(j, ':')) return false;
		if (strcmp(key, "keyid") == 0) {
			if (js_peek(j, &c) && c == '"') {
				if (!js_read_string(j, out->keyid, sizeof(out->keyid))) return false;
				has_kid = true;
			} else {
				if (!js_skip_value(j, 2)) return false;
			}
		} else if (strcmp(key, "sig") == 0) {
			if (js_peek(j, &c) && c == '"') {
				if (!js_read_string(j, out->sig, sizeof(out->sig))) return false;
				has_sig = true;
			} else {
				if (!js_skip_value(j, 2)) return false;
			}
		} else {
			if (!js_skip_value(j, 2)) return false;
		}
		if (!js_peek(j, &c)) return false;
		if (c == '}') { j->pos++; break; }
		if (c != ',') return false;
		j->pos++;
	}
	*valid_obj = has_kid && has_sig;
	return true;
}

static bool parse_ceiling_payload(const uint8_t *payload, size_t plen, op_ceiling *out,
				  char *err, int errlen)
{
	js_cur j = { (const char *)payload, plen, 0 };
	char c, key[64];
	char type[64] = "";
	char issued[64] = "";
	long long version = 0;
	bool got_version = false, got_platforms = false, got_mine = false;

	if (!js_expect(&j, '{')) return set_err(err, errlen, "payload is not JSON");
	if (!js_peek(&j, &c)) return set_err(err, errlen, "payload is truncated");
	if (c != '}') {
		for (;;) {
			if (!js_read_string(&j, key, sizeof(key)))
				return set_err(err, errlen, "payload JSON key error");
			if (!js_expect(&j, ':'))
				return set_err(err, errlen, "payload JSON syntax error");

			if (strcmp(key, "type") == 0) {
				if (!js_read_string(&j, type, sizeof(type)))
					return set_err(err, errlen, "ceiling type is not a string");
			} else if (strcmp(key, "version") == 0) {
				if (!js_read_int64(&j, &version))
					return set_err(err, errlen, "version is not an integer");
				got_version = true;
			} else if (strcmp(key, "issued") == 0) {
				if (!js_read_string(&j, issued, sizeof(issued)))
					return set_err(err, errlen, "issued is not a string");
			} else if (strcmp(key, "platforms") == 0) {
				if (!js_expect(&j, '{'))
					return set_err(err, errlen, "platforms is not an object");
				got_platforms = true;
				if (!js_peek(&j, &c)) return set_err(err, errlen, "platforms truncated");
				if (c != '}') {
					for (;;) {
						char pname[64];
						bool is_mine;
						if (!js_read_string(&j, pname, sizeof(pname)))
							return set_err(err, errlen, "bad platform key");
						if (!js_expect(&j, ':'))
							return set_err(err, errlen, "bad platform separator");
						if (!js_expect(&j, '['))
							return set_err(err, errlen, "platform %s is not a list", pname);
						is_mine = (strcmp(pname, OPENPAK_PLATFORM) == 0);
						if (is_mine) got_mine = true;
						if (!js_peek(&j, &c))
							return set_err(err, errlen, "platform %s list truncated", pname);
						if (c != ']') {
							for (;;) {
								char fam[OP_FAMILY_MAX];
								if (!js_read_string(&j, fam, sizeof(fam)) || !op_family_valid(fam))
									return set_err(err, errlen, "platform %s has a malformed family", pname);
								if (is_mine) {
									if (out->count >= OP_CEILING_MAX)
										return set_err(err, errlen, "too many ps3 families");
									snprintf(out->families[out->count++], OP_FAMILY_MAX, "%s", fam);
								}
								if (!js_peek(&j, &c))
									return set_err(err, errlen, "platform %s list truncated", pname);
								if (c == ']') { j.pos++; break; }
								if (c != ',')
									return set_err(err, errlen, "platform %s list syntax error", pname);
								j.pos++;
							}
						} else {
							j.pos++;
						}
						if (!js_peek(&j, &c)) return set_err(err, errlen, "platforms truncated");
						if (c == '}') { j.pos++; break; }
						if (c != ',') return set_err(err, errlen, "platforms syntax error");
						j.pos++;
					}
				} else {
					j.pos++;
				}
			} else {
				/* Unknown fields (e.g., ip_redirects) are ignored per contract. */
				if (!js_skip_value(&j, 1))
					return set_err(err, errlen, "payload contains invalid JSON");
			}

			if (!js_peek(&j, &c)) return set_err(err, errlen, "payload truncated");
			if (c == '}') { j.pos++; break; }
			if (c != ',') return set_err(err, errlen, "payload syntax error");
			j.pos++;
		}
	} else {
		j.pos++;
	}
	if (!js_eof(&j)) return set_err(err, errlen, "payload has trailing data");
	if (strcmp(type, "openpak-ceiling") != 0)
		return set_err(err, errlen, "not an openpak-ceiling");
	if (!got_version || version <= 0 || version > 1000000000LL)
		return set_err(err, errlen, "version is not a positive integer");
	if (!issued[0])
		return set_err(err, errlen, "no issued time");
	if (!got_platforms)
		return set_err(err, errlen, "no platforms");
	if (!got_mine || out->count <= 0)
		return set_err(err, errlen, "no " OPENPAK_PLATFORM " families");
	out->version = version;
	return true;
}

bool op_ceiling_verify(const char *envelope, size_t len, op_ceiling *out,
		       char *err, int errlen)
{
	js_cur j;
	char c, key[64];
	char *payload_b64 = NULL;
	uint8_t *payload = NULL;
	size_t plen = 0;
	env_sig sigs[MAX_ENV_SIGS];
	int nsig = 0;
	bool got_sigs = false, sig_ok = false, ok = false;
	int i, k;

	if (out) memset(out, 0, sizeof(*out));
	if (!envelope || !out || len == 0 || len > OP_ENVELOPE_MAX)
		return set_err(err, errlen, "envelope is %zu bytes", len);

	j.s = envelope;
	j.len = len;
	j.pos = 0;
	if (!js_expect(&j, '{')) return set_err(err, errlen, "envelope is not JSON");
	if (!js_peek(&j, &c)) return set_err(err, errlen, "envelope is truncated");
	if (c != '}') {
		for (;;) {
			if (!js_read_string(&j, key, sizeof(key))) {
				set_err(err, errlen, "envelope JSON key error");
				goto done;
			}
			if (!js_expect(&j, ':')) {
				set_err(err, errlen, "envelope JSON syntax error");
				goto done;
			}
			if (strcmp(key, "payload") == 0) {
				free(payload_b64);
				payload_b64 = NULL;
				if (!js_read_string_ex(&j, NULL, 0, &payload_b64, NULL)) {
					set_err(err, errlen, "payload is not a string");
					goto done;
				}
			} else if (strcmp(key, "signatures") == 0) {
				if (!js_expect(&j, '[')) {
					set_err(err, errlen, "signatures is not an array");
					goto done;
				}
				got_sigs = true;
				if (!js_peek(&j, &c)) { set_err(err, errlen, "signatures truncated"); goto done; }
				if (c != ']') {
					for (;;) {
						env_sig tmp;
						bool valid_obj = false;
						if (!parse_sig_obj(&j, &tmp, &valid_obj)) {
							set_err(err, errlen, "signature entry invalid JSON");
							goto done;
						}
						if (valid_obj && nsig < MAX_ENV_SIGS) sigs[nsig++] = tmp;
						if (!js_peek(&j, &c)) { set_err(err, errlen, "signatures truncated"); goto done; }
						if (c == ']') { j.pos++; break; }
						if (c != ',') { set_err(err, errlen, "signatures syntax error"); goto done; }
						j.pos++;
					}
				} else {
					j.pos++;
				}
			} else {
				if (!js_skip_value(&j, 1)) {
					set_err(err, errlen, "envelope invalid JSON");
					goto done;
				}
			}
			if (!js_peek(&j, &c)) { set_err(err, errlen, "envelope truncated"); goto done; }
			if (c == '}') { j.pos++; break; }
			if (c != ',') { set_err(err, errlen, "envelope syntax error"); goto done; }
			j.pos++;
		}
	} else {
		j.pos++;
	}
	if (!js_eof(&j)) { set_err(err, errlen, "envelope has trailing data"); goto done; }
	if (!payload_b64 || !(payload = b64decode(payload_b64, &plen))) {
		set_err(err, errlen, "payload is not valid base64");
		goto done;
	}
	if (!got_sigs || nsig == 0) {
		set_err(err, errlen, "no signatures");
		goto done;
	}

	/* Verify over the exact decoded payload bytes before parsing JSON. */
	for (i = 0; i < nsig && !sig_ok; i++) {
		size_t slen = 0;
		uint8_t *raw_sig = b64decode(sigs[i].sig, &slen);
		if (!raw_sig) continue;
		if (slen == 64) {
			for (k = 0; k < op_ceiling_key_count && !sig_ok; k++) {
				if (ascii_streq_ci(sigs[i].keyid, op_ceiling_keys[k].keyid))
					sig_ok = openpak_ed25519_verify(raw_sig, payload, plen, op_ceiling_keys[k].pub);
			}
		}
		free(raw_sig);
	}
	if (!sig_ok) {
		set_err(err, errlen, "no valid signature under a pinned key");
		goto done;
	}

	ok = parse_ceiling_payload(payload, plen, out, err, errlen);

done:
	free(payload);
	free(payload_b64);
	if (!ok && out) memset(out, 0, sizeof(*out));
	return ok;
}

/* ---- rollback protection & cached ceiling ----------------------------------------------- */

long long op_ceiling_highest_accepted(void)
{
	char path[320];
	size_t len = 0;
	char *s;
	long long v;

	data_path(path, sizeof(path), "ceiling.version");
	s = op_read_file(path, 64, &len);
	if (!s) return 0;
	v = strtoll(s, NULL, 10);
	free(s);
	return v > 0 ? v : 0;
}

static bool save_highest_accepted(long long version, char *err, int errlen)
{
	char path[320], num[32];
	int n;
	data_path(path, sizeof(path), "ceiling.version");
	n = snprintf(num, sizeof(num), "%lld\n", version);
	return op_write_file_atomic(path, num, (size_t)n, err, errlen);
}

bool op_ceiling_load_cached(op_ceiling *out, char *err, int errlen)
{
	char path[320], why[160];
	size_t len = 0;
	char *env;
	bool ok;
	long long high;

	if (err && errlen > 0) err[0] = '\0';
	if (out) memset(out, 0, sizeof(*out));
	data_path(path, sizeof(path), "ceiling.json");
	env = op_read_file(path, OP_ENVELOPE_MAX, &len);
	if (!env) return false;
	ok = op_ceiling_verify(env, len, out, why, sizeof(why));
	free(env);
	if (!ok) return set_err(err, errlen, "cached ceiling ignored: %s", why);
	high = op_ceiling_highest_accepted();
	if (out->version < high) {
		long long got = out->version;
		memset(out, 0, sizeof(*out));
		return set_err(err, errlen, "cached ceiling version %lld is older than %lld already accepted", got, high);
	}
	return true;
}

bool op_ceiling_accept(const char *envelope, size_t len, op_ceiling *out,
		       char *err, int errlen)
{
	char path[320], why[160];
	long long high;

	if (!op_ceiling_verify(envelope, len, out, why, sizeof(why)))
		return set_err(err, errlen, "fetched ceiling rejected: %s", why);
	high = op_ceiling_highest_accepted();
	if (out->version < high) {
		long long got = out->version;
		memset(out, 0, sizeof(*out));
		return set_err(err, errlen, "fetched ceiling version %lld is older than %lld", got, high);
	}
	/* Persist envelope first, then high-water mark: a crash in between still loads cleanly. */
	data_path(path, sizeof(path), "ceiling.json");
	if (!op_write_file_atomic(path, envelope, len, err, errlen)) {
		memset(out, 0, sizeof(*out));
		return false;
	}
	if (out->version > high) {
		if (!save_highest_accepted(out->version, err, errlen)) {
			memset(out, 0, sizeof(*out));
			return false;
		}
	}
	return true;
}

/* ---- PS3 profile filtering -------------------------------------------------------------- */

static void note_drop(char *dropped, int cap, const char *name)
{
	size_t n;
	if (!dropped || cap <= 0 || !name || !name[0]) return;
	n = strlen(dropped);
	if (n + 1 >= (size_t)cap) return;
	snprintf(dropped + n, (size_t)cap - n, "%s%s", n ? ", " : "", name);
}

static bool parse_redirect_list(js_cur *j, int kind, const op_ceiling *c,
				catcher_list *out_list, char *dropped, int droppedlen,
				char *err, int errlen)
{
	char ch;
	if (!js_expect(j, '[')) return set_err(err, errlen, "redirect list is not an array");
	if (!js_peek(j, &ch)) return set_err(err, errlen, "redirect list truncated");
	if (ch == ']') { j->pos++; return true; }
	for (;;) {
		char item[OP_FAMILY_MAX];
		if (!js_peek(j, &ch)) return set_err(err, errlen, "redirect list truncated");
		if (ch != '"') {
			if (!js_skip_value(j, 3)) return set_err(err, errlen, "redirect list invalid item");
			note_drop(dropped, droppedlen, "?");
		} else {
			if (!js_read_string(j, item, sizeof(item)))
				return set_err(err, errlen, "redirect string too long or invalid");
			if (kind == CATCHER_FAMILY) {
				if (!op_family_valid(item) || !op_ceiling_covers(c, item)) {
					note_drop(dropped, droppedlen, item);
				} else if (!catcher_add(out_list, CATCHER_FAMILY, item, (int)strlen(item))) {
					note_drop(dropped, droppedlen, item);
				}
			} else if (kind == CATCHER_EXACT) {
				if (!hostname_valid(item) || !op_ceiling_covers(c, item)) {
					note_drop(dropped, droppedlen, item);
				} else if (!catcher_add(out_list, CATCHER_EXACT, item, (int)strlen(item))) {
					note_drop(dropped, droppedlen, item);
				}
			} else {
				/* never entries only narrow catching; still validate hostname syntax */
				if (!hostname_valid(item) ||
				    !catcher_add(out_list, CATCHER_NEVER, item, (int)strlen(item))) {
					note_drop(dropped, droppedlen, item);
				}
			}
		}
		if (!js_peek(j, &ch)) return set_err(err, errlen, "redirect list truncated");
		if (ch == ']') { j->pos++; break; }
		if (ch != ',') return set_err(err, errlen, "redirect list syntax error");
		j->pos++;
	}
	return true;
}

bool op_profile_filter(const char *json, size_t len, const op_ceiling *c,
		       catcher_list *out_list, char *dropped, int droppedlen,
		       char *err, int errlen)
{
	js_cur j;
	char ch, key[64];
	long long version = 1;
	bool got_version = false, got_redirect = false, got_ip = false;
	char platform[32] = "";

	if (dropped && droppedlen > 0) dropped[0] = '\0';
	if (out_list) memset(out_list, 0, sizeof(*out_list));
	if (!json || !c || !out_list || len == 0 || len > OP_PROFILE_MAX)
		return set_err(err, errlen, "profile is %zu bytes", len);
	if (c->count <= 0)
		return set_err(err, errlen, "ceiling has no families");

	j.s = json;
	j.len = len;
	j.pos = 0;
	if (!js_expect(&j, '{')) return set_err(err, errlen, "profile is not JSON");
	if (!js_peek(&j, &ch)) return set_err(err, errlen, "profile is truncated");
	if (ch != '}') {
		for (;;) {
			if (!js_read_string(&j, key, sizeof(key)))
				return set_err(err, errlen, "profile JSON key error");
			if (!js_expect(&j, ':'))
				return set_err(err, errlen, "profile JSON syntax error");

			if (strcmp(key, "version") == 0) {
				if (!js_read_int64(&j, &version))
					return set_err(err, errlen, "profile version is not an integer");
				got_version = true;
			} else if (strcmp(key, "platform") == 0) {
				if (!js_read_string(&j, platform, sizeof(platform)))
					return set_err(err, errlen, "profile platform is not a string");
			} else if (strcmp(key, "server") == 0) {
				if (!js_expect(&j, '{'))
					return set_err(err, errlen, "profile server is not an object");
				if (!js_peek(&j, &ch)) return set_err(err, errlen, "profile server truncated");
				if (ch != '}') {
					for (;;) {
						char sk[64];
						if (!js_read_string(&j, sk, sizeof(sk)))
							return set_err(err, errlen, "profile server key error");
						if (!js_expect(&j, ':'))
							return set_err(err, errlen, "profile server syntax error");
						if (strcmp(sk, "address") == 0) {
							char addr[64];
							if (!js_read_string(&j, addr, sizeof(addr)) ||
							    !ipv4_parse(addr, out_list->ip))
								return set_err(err, errlen, "profile server address is not IPv4");
							got_ip = true;
						} else {
							if (!js_skip_value(&j, 2))
								return set_err(err, errlen, "profile server invalid JSON");
						}
						if (!js_peek(&j, &ch)) return set_err(err, errlen, "profile server truncated");
						if (ch == '}') { j.pos++; break; }
						if (ch != ',') return set_err(err, errlen, "profile server syntax error");
						j.pos++;
					}
				} else {
					j.pos++;
				}
			} else if (strcmp(key, "redirect") == 0) {
				if (!js_expect(&j, '{'))
					return set_err(err, errlen, "profile redirect is not an object");
				got_redirect = true;
				if (!js_peek(&j, &ch)) return set_err(err, errlen, "profile redirect truncated");
				if (ch != '}') {
					for (;;) {
						char rk[64];
						if (!js_read_string(&j, rk, sizeof(rk)))
							return set_err(err, errlen, "profile redirect key error");
						if (!js_expect(&j, ':'))
							return set_err(err, errlen, "profile redirect syntax error");
						if (strcmp(rk, "suffixes") == 0) {
							if (!parse_redirect_list(&j, CATCHER_FAMILY, c, out_list,
										 dropped, droppedlen, err, errlen))
								goto fail;
						} else if (strcmp(rk, "exact") == 0) {
							if (!parse_redirect_list(&j, CATCHER_EXACT, c, out_list,
										 dropped, droppedlen, err, errlen))
								goto fail;
						} else if (strcmp(rk, "never") == 0) {
							if (!parse_redirect_list(&j, CATCHER_NEVER, c, out_list,
										 dropped, droppedlen, err, errlen))
								goto fail;
						} else {
							if (!js_skip_value(&j, 2)) {
								set_err(err, errlen, "profile redirect invalid JSON");
								goto fail;
							}
						}
						if (!js_peek(&j, &ch)) { set_err(err, errlen, "profile redirect truncated"); goto fail; }
						if (ch == '}') { j.pos++; break; }
						if (ch != ',') { set_err(err, errlen, "profile redirect syntax error"); goto fail; }
						j.pos++;
					}
				} else {
					j.pos++;
				}
			} else {
				if (!js_skip_value(&j, 1)) {
					set_err(err, errlen, "profile invalid JSON");
					goto fail;
				}
			}

			if (!js_peek(&j, &ch)) { set_err(err, errlen, "profile truncated"); goto fail; }
			if (ch == '}') { j.pos++; break; }
			if (ch != ',') { set_err(err, errlen, "profile syntax error"); goto fail; }
			j.pos++;
		}
	} else {
		j.pos++;
	}
	if (!js_eof(&j)) { set_err(err, errlen, "profile has trailing data"); goto fail; }
	if (got_version && version != 1) {
		set_err(err, errlen, "profile version %lld is not 1", version);
		goto fail;
	}
	if (strcmp(platform, OPENPAK_PLATFORM) != 0) {
		set_err(err, errlen, "profile is for %s, not " OPENPAK_PLATFORM, platform[0] ? platform : "nothing");
		goto fail;
	}
	if (!got_redirect) {
		set_err(err, errlen, "profile has no redirect section");
		goto fail;
	}
	if (!got_ip) {
		set_err(err, errlen, "profile has no server IPv4 address");
		goto fail;
	}
	if (catcher_family_count(out_list) <= 0) {
		set_err(err, errlen, "no profile name lies inside the signed ceiling");
		goto fail;
	}
	return true;

fail:
	memset(out_list, 0, sizeof(*out_list));
	return false;
}

/* ---- refresh metadata & 6h/reconnect cadence -------------------------------------------- */

bool op_list_meta_load(op_list_meta *m)
{
	char path[320];
	size_t len = 0;
	char *buf, *p;

	if (!m) return false;
	memset(m, 0, sizeof(*m));
	data_path(path, sizeof(path), "list.meta");
	buf = op_read_file(path, 1024, &len);
	if (!buf) return false;

	p = buf;
	while (*p) {
		char *nl = strchr(p, '\n');
		if (nl) *nl = '\0';
		if (strncmp(p, "fetched=", 8) == 0)
			m->fetched = strtoull(p + 8, NULL, 10);
		else if (strncmp(p, "next_refresh=", 13) == 0)
			m->next_refresh = strtoull(p + 13, NULL, 10);
		else if (strncmp(p, "version=", 8) == 0)
			m->version = (int)strtol(p + 8, NULL, 10);
		else if (strncmp(p, "source=", 7) == 0)
			snprintf(m->source, sizeof(m->source), "%s", p + 7);
		else if (strncmp(p, "was_offline=", 12) == 0)
			m->was_offline = (atoi(p + 12) != 0);
		if (!nl) break;
		p = nl + 1;
	}
	free(buf);
	return true;
}

bool op_list_meta_save(const op_list_meta *m, char *err, int errlen)
{
	char path[320], buf[256];
	int n;
	if (!m) return set_err(err, errlen, "null metadata");
	data_path(path, sizeof(path), "list.meta");
	n = snprintf(buf, sizeof(buf),
		     "fetched=%llu\nnext_refresh=%llu\nversion=%d\nsource=%s\nwas_offline=%d\n",
		     m->fetched, m->next_refresh, m->version,
		     m->source[0] ? m->source : "compiled", m->was_offline ? 1 : 0);
	return op_write_file_atomic(path, buf, (size_t)n, err, errlen);
}

unsigned long long op_refresh_interval_secs(unsigned int seed)
{
	/* 6h +/- 10% jitter: [21600 - 2160, 21600 + 2160] = [19440, 23760] seconds. */
	unsigned int span = (unsigned int)(OP_REFRESH_JITTER * 2ULL + 1ULL); /* 4321 */
	unsigned long long offset = (unsigned long long)(seed % span);
	return (OP_REFRESH_BASE_SECS - OP_REFRESH_JITTER) + offset;
}

bool op_list_needs_refresh(unsigned long long now, bool online, bool force,
			   const op_list_meta *meta, op_refresh_reason *reason)
{
	op_refresh_reason r = OP_REFRESH_NONE;

	if (!online) {
		if (reason) *reason = OP_REFRESH_NONE;
		return false;
	}
	if (force) {
		r = OP_REFRESH_FORCED;
	} else if (!meta || meta->fetched == 0 || strcmp(meta->source, "fetched") != 0) {
		r = OP_REFRESH_NO_CACHE;
	} else if (meta->was_offline) {
		r = OP_REFRESH_RECONNECT;
	} else if (now > 0 && now < meta->fetched) {
		r = OP_REFRESH_CLOCK_BACK;
	} else {
		unsigned long long due = meta->next_refresh;
		if (due == 0) due = meta->fetched + OP_REFRESH_BASE_SECS;
		if (now >= due) r = OP_REFRESH_STALE;
	}

	if (reason) *reason = r;
	return r != OP_REFRESH_NONE;
}

const char *op_refresh_reason_str(op_refresh_reason r)
{
	switch (r) {
	case OP_REFRESH_NONE:       return "fresh";
	case OP_REFRESH_NO_CACHE:   return "no fetched cache yet";
	case OP_REFRESH_STALE:      return "6h refresh due";
	case OP_REFRESH_RECONNECT:  return "network reconnected";
	case OP_REFRESH_CLOCK_BACK: return "clock moved backwards";
	case OP_REFRESH_FORCED:     return "forced";
	default:                    return "unknown";
	}
}

/* ---- cache read/write + compiled fallback ----------------------------------------------- */

void op_list_compiled_fallback(catchcache_t *out)
{
	int i;
	if (!out) return;
	memset(out, 0, sizeof(*out));
	out->version = OPENPAK_LIST_VERSION;
	out->fetched = 0;
	snprintf(out->source, sizeof(out->source), "compiled");
	out->list.ip[0] = OPENPAK_LIST_IP0;
	out->list.ip[1] = OPENPAK_LIST_IP1;
	out->list.ip[2] = OPENPAK_LIST_IP2;
	out->list.ip[3] = OPENPAK_LIST_IP3;
	for (i = 0; i < OPENPAK_LIST_N; i++) {
		catcher_add(&out->list, openpak_catch[i].kind,
			    openpak_catch[i].name, (int)strlen(openpak_catch[i].name));
	}
}

bool op_list_write_cache(const catchcache_t *c, char *err, int errlen)
{
	char path[320];
	char buf[CATCHCACHE_MAX_SIZE];
	int n;

	n = catchcache_serialize(c, buf, (int)sizeof(buf));
	if (n <= 0) return set_err(err, errlen, "could not serialize verified catchlist");
	data_path(path, sizeof(path), "catchlist.dat");
	return op_write_file_atomic(path, buf, (size_t)n, err, errlen);
}

bool op_list_read_cache(int min_version, catchcache_t *out)
{
	char path[320];
	size_t len = 0;
	char *buf;
	int ok;

	if (!out) return false;
	data_path(path, sizeof(path), "catchlist.dat");
	buf = op_read_file(path, CATCHCACHE_MAX_SIZE, &len);
	if (!buf) { memset(out, 0, sizeof(*out)); return false; }
	ok = catchcache_parse(buf, (int)len, min_version, out);
	free(buf);
	return ok != 0;
}

/* ---- source resolution: fetched -> bundled -> compiled ---------------------------------- */

static bool try_bundled(long long min_version, catchcache_t *out, char *dropped, int droppedlen,
			char *err, int errlen)
{
	char cpath[320], ppath[320], why[160];
	size_t clen = 0, plen = 0;
	char *cenv = NULL, *pjson = NULL;
	op_ceiling ceil;
	bool ok = false;

	memset(out, 0, sizeof(*out));
	bundle_path(cpath, sizeof(cpath), "ceiling.json");
	bundle_path(ppath, sizeof(ppath), "profile-ps3.json");
	cenv = op_read_file(cpath, OP_ENVELOPE_MAX, &clen);
	pjson = op_read_file(ppath, OP_PROFILE_MAX, &plen);
	if (!cenv || !pjson) goto done;

	if (!op_ceiling_verify(cenv, clen, &ceil, why, sizeof(why))) {
		set_err(err, errlen, "bundled ceiling rejected: %s", why);
		goto done;
	}
	if (ceil.version < min_version) {
		set_err(err, errlen, "bundled ceiling v%lld older than v%lld", ceil.version, min_version);
		goto done;
	}
	if (!op_profile_filter(pjson, plen, &ceil, &out->list, dropped, droppedlen, why, sizeof(why))) {
		set_err(err, errlen, "bundled profile rejected: %s", why);
		goto done;
	}
	out->version = (int)ceil.version;
	out->fetched = 0;
	snprintf(out->source, sizeof(out->source), "bundled");
	ok = true;

done:
	free(cenv);
	free(pjson);
	if (!ok) memset(out, 0, sizeof(*out));
	return ok;
}

static bool try_fetched_cached(catchcache_t *out, char *dropped, int droppedlen,
			       char *err, int errlen)
{
	op_ceiling ceil;
	op_list_meta meta;
	char ppath[320], why[160];
	size_t plen = 0;
	char *pjson = NULL;

	memset(out, 0, sizeof(*out));
	if (!op_ceiling_load_cached(&ceil, why, sizeof(why))) {
		if (why[0]) set_err(err, errlen, "%s", why);
		return false;
	}
	data_path(ppath, sizeof(ppath), "profile.json");
	pjson = op_read_file(ppath, OP_PROFILE_MAX, &plen);
	if (!pjson) return false;
	if (!op_profile_filter(pjson, plen, &ceil, &out->list, dropped, droppedlen, why, sizeof(why))) {
		free(pjson);
		set_err(err, errlen, "cached profile ignored: %s", why);
		return false;
	}
	free(pjson);
	out->version = (int)ceil.version;
	out->fetched = op_list_meta_load(&meta) ? meta.fetched : 0;
	snprintf(out->source, sizeof(out->source), "fetched");
	return true;
}

bool op_list_resolve(const catchcache_t *compiled, catchcache_t *out,
		     char *dropped, int droppedlen, char *err, int errlen)
{
	catchcache_t fetched_cc, bundled_cc, fallback_cc;
	char fdrop[256] = "", bdrop[256] = "", ferr[160] = "", berr[160] = "";
	bool have_fetched, have_bundled;
	long long high = op_ceiling_highest_accepted();

	if (err && errlen > 0) err[0] = '\0';
	if (dropped && droppedlen > 0) dropped[0] = '\0';
	if (!out) return set_err(err, errlen, "null output");

	if (compiled) fallback_cc = *compiled;
	else op_list_compiled_fallback(&fallback_cc);

	have_fetched = try_fetched_cached(&fetched_cc, fdrop, sizeof(fdrop), ferr, sizeof(ferr));
	have_bundled = try_bundled(high, &bundled_cc, bdrop, sizeof(bdrop), berr, sizeof(berr));

	/* Source order: fetched -> bundled -> compiled fallback.
	 * If a newer package carries a strictly higher verified bundled ceiling than an older
	 * cached fetch (e.g. after upgrading offline), prefer the higher version to avoid downgrade. */
	if (have_fetched && (!have_bundled || fetched_cc.version >= bundled_cc.version)) {
		*out = fetched_cc;
		if (dropped && droppedlen > 0) snprintf(dropped, (size_t)droppedlen, "%s", fdrop);
	} else if (have_bundled) {
		*out = bundled_cc;
		if (dropped && droppedlen > 0) snprintf(dropped, (size_t)droppedlen, "%s", bdrop);
		if (bundled_cc.version > high)
			save_highest_accepted(bundled_cc.version, NULL, 0);
		if (ferr[0] && err && errlen > 0) snprintf(err, (size_t)errlen, "%s", ferr);
	} else {
		*out = fallback_cc;
		if (ferr[0] && err && errlen > 0) snprintf(err, (size_t)errlen, "%s", ferr);
		else if (berr[0] && err && errlen > 0) snprintf(err, (size_t)errlen, "%s", berr);
	}

	/* Keep catchlist.dat synchronized for the VSH plugin and future game-side stubs. */
	{
		char werr[160];
		if (!op_list_write_cache(out, werr, sizeof(werr)) && err && errlen > 0 && !err[0])
			snprintf(err, (size_t)errlen, "%s", werr);
	}
	return true;
}

bool op_list_apply_fetched(const char *ceiling_env, size_t ceiling_len,
			   const char *profile_json, size_t profile_len,
			   unsigned long long now, unsigned int jitter_seed,
			   const catchcache_t *compiled, catchcache_t *out,
			   char *dropped, int droppedlen, char *err, int errlen)
{
	op_ceiling ceil;
	bool have_ceil = false;
	char cerr[160] = "", perr[160] = "", werr[160] = "";
	catchcache_t candidate;
	op_list_meta meta;

	if (err && errlen > 0) err[0] = '\0';
	if (dropped && droppedlen > 0) dropped[0] = '\0';
	if (!out) return set_err(err, errlen, "null output");

	/* 1. Accept freshly fetched ceiling if provided (Ed25519 + rollback check). */
	if (ceiling_env && ceiling_len > 0) {
		if (op_ceiling_accept(ceiling_env, ceiling_len, &ceil, cerr, sizeof(cerr)))
			have_ceil = true;
	}
	/* If ceiling fetch was omitted or rejected, fall back to cached verified ceiling. */
	if (!have_ceil) {
		char lerr[160] = "";
		if (op_ceiling_load_cached(&ceil, lerr, sizeof(lerr))) {
			have_ceil = true;
		} else {
			/* No cached ceiling yet: try verifying the bundled ceiling on-console. */
			char cpath[320];
			size_t clen = 0;
			char *benv;
			bundle_path(cpath, sizeof(cpath), "ceiling.json");
			benv = op_read_file(cpath, OP_ENVELOPE_MAX, &clen);
			if (benv) {
				if (op_ceiling_accept(benv, clen, &ceil, lerr, sizeof(lerr)))
					have_ceil = true;
				free(benv);
			}
		}
	}

	if (!have_ceil) {
		/* No verified ceiling available at all; preserve prior/resolved list without shrinking. */
		op_list_resolve(compiled, out, NULL, 0, NULL, 0);
		return set_err(err, errlen, "%s", cerr[0] ? cerr : "no verified ceiling available");
	}

	/* 2. Filter freshly fetched profile through the verified ceiling. */
	if (profile_json && profile_len > 0) {
		memset(&candidate, 0, sizeof(candidate));
		if (op_profile_filter(profile_json, profile_len, &ceil, &candidate.list,
				      dropped, droppedlen, perr, sizeof(perr))) {
			char ppath[320];
			data_path(ppath, sizeof(ppath), "profile.json");
			if (!op_write_file_atomic(ppath, profile_json, profile_len, werr, sizeof(werr)))
				return set_err(err, errlen, "%s", werr);

			candidate.version = (int)ceil.version;
			candidate.fetched = now;
			snprintf(candidate.source, sizeof(candidate.source), "fetched");

			if (!op_list_write_cache(&candidate, werr, sizeof(werr)))
				return set_err(err, errlen, "%s", werr);

			memset(&meta, 0, sizeof(meta));
			meta.fetched = now;
			meta.next_refresh = now + op_refresh_interval_secs(jitter_seed);
			meta.version = candidate.version;
			snprintf(meta.source, sizeof(meta.source), "fetched");
			meta.was_offline = false;
			op_list_meta_save(&meta, NULL, 0);

			*out = candidate;
			if (cerr[0] && err && errlen > 0)
				snprintf(err, (size_t)errlen, "%s (kept verified ceiling v%d)", cerr, candidate.version);
			return true;
		}
		/* Profile failed validation: keep the last good list intact! */
		op_list_resolve(compiled, out, NULL, 0, NULL, 0);
		return set_err(err, errlen, "profile rejected: %s", perr);
	}

	/* 3. No new profile provided (e.g. profile fetch failed), re-resolve from cached/bundled. */
	op_list_resolve(compiled, out, dropped, droppedlen, NULL, 0);
	return set_err(err, errlen, "%s", cerr[0] ? cerr : "profile not fetched; keeping saved list");
}

/* ---- status-screen formatting ----------------------------------------------------------- */

void op_format_fetched_time(unsigned long long epoch, char *out, size_t out_len)
{
	time_t t;
	struct tm *g;

	if (!out || out_len == 0) return;
	if (epoch == 0) {
		snprintf(out, out_len, "never");
		return;
	}
	t = (time_t)epoch;
	g = gmtime(&t);
	if (!g) {
		snprintf(out, out_len, "%llu", epoch);
		return;
	}
	snprintf(out, out_len, "%04d-%02d-%02d %02d:%02d UTC",
		 g->tm_year + 1900, g->tm_mon + 1, g->tm_mday, g->tm_hour, g->tm_min);
}

void op_format_catcher_line(bool plugin_listed, bool catcher_ran, const char *state,
			    int version, int families, unsigned long long fetched,
			    const char *source, unsigned caught, unsigned passed,
			    char *out, size_t out_len)
{
	(void)caught;
	if (!out || out_len == 0) return;
	if (!plugin_listed) {
		snprintf(out, out_len, "off (not installed)");
	} else if (!catcher_ran) {
		snprintf(out, out_len, "not run yet");
	} else if (state && strcmp(state, "on") == 0) {
		char when[32];
		const char *src = (source && source[0]) ? source : "compiled";
		op_format_fetched_time(fetched, when, sizeof(when));
		snprintf(out, out_len, "on, %d families (list v%d, fetched %s, %s)",
			 families, version, when, src);
	} else if (state && strncmp(state, "pass-through", 12) == 0) {
		snprintf(out, out_len, "%s (installed, nothing redirected), %u lookups passed",
			 state, passed);
	} else {
		snprintf(out, out_len, "%s", (state && state[0]) ? state : "unknown");
	}
}
