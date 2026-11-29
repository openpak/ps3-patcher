/*
 * Host-side unit tests for the PS3 Patcher on-console signed-ceiling contract:
 *  - Ed25519 verification (RFC 8032 vectors, canonical S < L, flipped bits)
 *  - Signed ceiling envelope parsing & pinned key enforcement (including live dist/ceiling.json)
 *  - Version rollback protection (monotonic high-water mark on accept and cache load)
 *  - PS3 profile filtering (drop out-of-ceiling one-by-one, preserve never entries)
 *  - Verified catchlist cache (catchcache.h) round-trip, checksum, truncation & rollback checks
 *  - Source order (fetched -> bundled -> compiled fallback) and never-shrink guarantee
 *  - 6h (+/-10% jitter) and offline->online reconnect refresh cadence
 *  - Main status screen line formatting: "on, N families (list vX, fetched <time>, source)"
 *
 * Build & run (from repo root):
 *   make test
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "catcher.h"
#include "catchcache.h"
#include "ceiling.h"
#include "ed25519.h"

static int fails;
#define CHECK(c) do { \
	if (!(c)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
		fails++; \
	} \
} while (0)

static void unhex(const char *h, uint8_t *out)
{
	size_t i;
	for (i = 0; h[2 * i]; i++) {
		unsigned v = 0;
		sscanf(h + 2 * i, "%2x", &v);
		out[i] = (uint8_t)v;
	}
}

/* Throwaway test key (seed 00 01 .. 1f), never the production key. */
static const op_pinned_key test_key = {
	"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c",
	{
		0x03, 0xa1, 0x07, 0xbf, 0xf3, 0xce, 0x10, 0xbe,
		0x1d, 0x70, 0xdd, 0x18, 0xe7, 0x4b, 0xc0, 0x99,
		0x67, 0xe4, 0xd6, 0x30, 0x9b, 0xa5, 0x0d, 0x5f,
		0x1d, 0xdc, 0x86, 0x64, 0x12, 0x55, 0x31, 0xb8,
	},
};

static const char ENV_V2[] =
	"{\"payload\":\"eyJ0eXBlIjoib3BlbnBhay1jZWlsaW5nIiwidmVyc2lvbiI6MiwiaXNzdWVkIjoiMjAyNi0xMS0wMVQwMDowMDowMFoiLCJwbGF0Zm9ybXMiOnsicHMzIjpbIi5wbGF5c3RhdGlvbi5uZXQiXX19\","
	"\"signatures\":[{\"keyid\":\"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c\","
	"\"sig\":\"ko+Q2kDqL8w/gok+69c+frx1VSjwfh2+Q19neXDOvYHb+btHvHUh8nuhcwH/eEZ2gpcd5F2d4SMlBzjx9f+9Ag==\"}]}";

static const char ENV_V3[] =
	"{\"payload\":\"eyJ0eXBlIjoib3BlbnBhay1jZWlsaW5nIiwidmVyc2lvbiI6MywiaXNzdWVkIjoiMjAyNi0xMS0wNFQwNjo0MTo0MloiLCJwbGF0Zm9ybXMiOnsicHMzIjpbIi5wbGF5c3RhdGlvbi5jb20iLCIucGxheXN0YXRpb24ubmV0IiwiLnBsYXlzdGF0aW9uLm9yZyIsIi5zb255ZW50ZXJ0YWlubWVudG5ldHdvcmsuY29tIl0sIndpaXUiOlsiLm5pbnRlbmRvLm5ldCIsIi5vcGVucGFrLm9yZyJdfSwiaXBfcmVkaXJlY3RzIjp7InN3aXRjaCI6W3siZnJvbSI6IjEuMi4zLjQ6MSIsInRvIjoiNS42LjcuODoyIn1dfX0=\","
	"\"signatures\":[{\"keyid\":\"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c\","
	"\"sig\":\"N11dzdt+3ySQmNkt96Sl3tiYAwoVm46QfuQUythJ6GP+ks1fUDAzUbrdAOxKm36RQRG+ex3HaXC3GoqvhViVDw==\"}]}";

static const char ENV_V4_BAD[] =
	"{\"payload\":\"eyJ0eXBlIjoib3BlbnBhay1jZWlsaW5nIiwidmVyc2lvbiI6NCwiaXNzdWVkIjoiMjAyNi0xMS0wNVQwMDowMDowMFoiLCJwbGF0Zm9ybXMiOnsicHMzIjpbIi5wbGF5c3RhdGlvbi5uZXQiXSwid2lpdSI6WyIuY29tIl19fQ==\","
	"\"signatures\":[{\"keyid\":\"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c\","
	"\"sig\":\"yzkTvNUyhNFAcCj7Sd5AcATtjkqaSiNMXmj0C/YAnNTk4l+iJ8gr8GEnwR2Em1DSS+7P04Emq6LNU1AJb4IOCQ==\"}]}";

static const char ENV_V5[] =
	"{\"payload\":\"eyJ0eXBlIjoib3BlbnBhay1jZWlsaW5nIiwidmVyc2lvbiI6NSwiaXNzdWVkIjoiMjAyNi0xMS0xMFQxMjowMDowMFoiLCJwbGF0Zm9ybXMiOnsicHMzIjpbIi5wbGF5c3RhdGlvbi5jb20iLCIucGxheXN0YXRpb24ubmV0IiwiLnBsYXlzdGF0aW9uLm9yZyIsIi5zb255ZW50ZXJ0YWlubWVudG5ldHdvcmsuY29tIiwiLmV4dHJhLXBzMy5leGFtcGxlIl19fQ==\","
	"\"signatures\":[{\"keyid\":\"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c\","
	"\"sig\":\"A1Q4kE87LQ1/GngCv6Akc9xXYv7DzYBsh3QqN7/QJbe5UBJBGRN0pnU2spacWJam9BwqtxUxo9XM+PlMv1vYBQ==\"}]}";

static const char ENV_V3_UNPINNED[] =
	"{\"payload\":\"eyJ0eXBlIjoib3BlbnBhay1jZWlsaW5nIiwidmVyc2lvbiI6MywiaXNzdWVkIjoiMjAyNi0xMS0wNFQwNjo0MTo0MloiLCJwbGF0Zm9ybXMiOnsicHMzIjpbIi5wbGF5c3RhdGlvbi5jb20iLCIucGxheXN0YXRpb24ubmV0IiwiLnBsYXlzdGF0aW9uLm9yZyIsIi5zb255ZW50ZXJ0YWlubWVudG5ldHdvcmsuY29tIl0sIndpaXUiOlsiLm5pbnRlbmRvLm5ldCIsIi5vcGVucGFrLm9yZyJdfSwiaXBfcmVkaXJlY3RzIjp7InN3aXRjaCI6W3siZnJvbSI6IjEuMi4zLjQ6MSIsInRvIjoiNS42LjcuODoyIn1dfX0=\","
	"\"signatures\":[{\"keyid\":\"448f04ffcba874db93d9fd02520daa583a92b1f20b100ff791202a6d7a93e0de\","
	"\"sig\":\"uIIQFoiPICHj4Y8MjZURurosc3H+w5lXPRKXfv6NjDCpARlFe7HyiUXz1vzkdFhhDWgNiLl5s0KghPBWH9trAw==\"}]}";

static const char ENV_V3_OTHER_SIG[] =
	"{\"payload\":\"eyJ0eXBlIjoib3BlbnBhay1jZWlsaW5nIiwidmVyc2lvbiI6MywiaXNzdWVkIjoiMjAyNi0xMS0wNFQwNjo0MTo0MloiLCJwbGF0Zm9ybXMiOnsicHMzIjpbIi5wbGF5c3RhdGlvbi5jb20iLCIucGxheXN0YXRpb24ubmV0IiwiLnBsYXlzdGF0aW9uLm9yZyIsIi5zb255ZW50ZXJ0YWlubWVudG5ldHdvcmsuY29tIl0sIndpaXUiOlsiLm5pbnRlbmRvLm5ldCIsIi5vcGVucGFrLm9yZyJdfSwiaXBfcmVkaXJlY3RzIjp7InN3aXRjaCI6W3siZnJvbSI6IjEuMi4zLjQ6MSIsInRvIjoiNS42LjcuODoyIn1dfX0=\","
	"\"signatures\":[{\"keyid\":\"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c\","
	"\"sig\":\"uIIQFoiPICHj4Y8MjZURurosc3H+w5lXPRKXfv6NjDCpARlFe7HyiUXz1vzkdFhhDWgNiLl5s0KghPBWH9trAw==\"}]}";

static const char PROFILE_PS3[] =
	"{\"version\":1,\"generated_at\":1794344630,\"platform\":\"ps3\","
	"\"server\":{\"address\":\"145.241.199.19\",\"https_port\":443,\"http_port\":80},"
	"\"redirect\":{\"suffixes\":[\".playstation.com\",\".playstation.net\",\".playstation.org\","
	"\".sonyentertainmentnetwork.com\",\".outside.example\",\".com\"],"
	"\"exact\":[\"auth.playstation.net\",\"evil.example.org\"],"
	"\"never\":[\"b0.ww.np.dl.playstation.net\"]},"
	"\"services\":[],\"recheck_after\":21600}";

static const char PROFILE_PS3_V5[] =
	"{\"version\":1,\"generated_at\":1794350000,\"platform\":\"ps3\","
	"\"server\":{\"address\":\"198.51.100.42\",\"https_port\":443,\"http_port\":80},"
	"\"redirect\":{\"suffixes\":[\".playstation.net\",\".extra-ps3.example\"],"
	"\"exact\":[],\"never\":[\"b0.ww.np.dl.playstation.net\"]}}";

static void write_file(const char *dir, const char *name, const char *text)
{
	char p[320];
	FILE *f;
	snprintf(p, sizeof(p), "%s/%s", dir, name);
	f = fopen(p, "wb");
	CHECK(f != NULL);
	if (f) {
		fwrite(text, 1, strlen(text), f);
		fclose(f);
	}
}

static void rm_file(const char *dir, const char *name)
{
	char p[320];
	snprintf(p, sizeof(p), "%s/%s", dir, name);
	remove(p);
}

static void clean_dir(const char *dir)
{
	static const char *const names[] = {
		"ceiling.json", "ceiling.version", "profile.json",
		"profile-ps3.json", "list.meta", "catchlist.dat",
	};
	size_t i;
	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		rm_file(dir, names[i]);
}

static void test_ed25519(void)
{
	uint8_t pub[32], sig[64], msg = 0x72;

	/* RFC 8032 section 7.1, test 1 (empty message) */
	unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pub);
	unhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
	      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", sig);
	CHECK(openpak_ed25519_verify(sig, NULL, 0, pub));
	sig[10] ^= 1;
	CHECK(!openpak_ed25519_verify(sig, NULL, 0, pub));

	/* RFC 8032 section 7.1, test 2 (1-byte message 0x72) */
	unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", pub);
	unhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
	      "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", sig);
	CHECK(openpak_ed25519_verify(sig, &msg, 1, pub));
	msg = 0x73;
	CHECK(!openpak_ed25519_verify(sig, &msg, 1, pub));

	/* Non-canonical S >= L rejected */
	msg = 0x72;
	sig[63] |= 0xf0;
	CHECK(!openpak_ed25519_verify(sig, &msg, 1, pub));
}

static void test_production_staged_ceiling(void)
{
	size_t clen = 0, plen = 0;
	char *cenv = op_read_file("dist/ceiling.json", OP_ENVELOPE_MAX, &clen);
	char *pjson = op_read_file("dist/profile-ps3.json", OP_PROFILE_MAX, &plen);
	if (cenv && pjson) {
		op_ceiling c;
		catcher_list l;
		char dropped[256], err[256];
		CHECK(op_ceiling_verify(cenv, clen, &c, err, sizeof(err)));
		CHECK(c.version >= 18);
		CHECK(c.count >= 4);
		CHECK(op_ceiling_covers(&c, "native-ps3.np.ac.playstation.net"));
		CHECK(!op_ceiling_covers(&c, "nintendo.net"));
		CHECK(op_profile_filter(pjson, plen, &c, &l, dropped, sizeof(dropped), err, sizeof(err)));
		CHECK(catcher_family_count(&l) >= 4);
		CHECK(catcher_match(&l, "b0.ww.np.dl.playstation.net") < 0);
		CHECK(catcher_match(&l, "a0.ww.np.dl.playstation.net") >= 0);
		CHECK(catcher_match(&l, "native-ps3.np.ac.playstation.net") >= 0);
		CHECK(catcher_match(&l, "jellyfin.lan") < 0);
	}
	free(cenv);
	free(pjson);
}

static void test_envelope_and_filtering(void)
{
	op_ceiling c;
	char err[256], dropped[256];
	char flipped[1024];
	const op_pinned_key *orig_keys = op_ceiling_keys;
	int orig_count = op_ceiling_key_count;

	/* Family syntax rules */
	CHECK(op_family_valid(".playstation.net"));
	CHECK(op_family_valid(".sonyentertainmentnetwork.com"));
	CHECK(!op_family_valid(".com"));
	CHECK(!op_family_valid("playstation.net"));
	CHECK(!op_family_valid(".PlayStation.net"));
	CHECK(!op_family_valid(".a..b.com"));
	CHECK(!op_family_valid(".a.com."));
	CHECK(!op_family_valid(".-a.com"));

	/* Production pinned key MUST reject envelopes signed by the throwaway test key */
	CHECK(!op_ceiling_verify(ENV_V3, strlen(ENV_V3), &c, err, sizeof(err)));

	/* Switch to throwaway test key */
	op_ceiling_keys = &test_key;
	op_ceiling_key_count = 1;

	/* Valid v3 envelope */
	CHECK(op_ceiling_verify(ENV_V3, strlen(ENV_V3), &c, err, sizeof(err)));
	CHECK(c.version == 3);
	CHECK(c.count == 4);
	CHECK(op_ceiling_covers(&c, "playstation.net"));
	CHECK(op_ceiling_covers(&c, "native-ps3.np.ac.playstation.net"));
	CHECK(op_ceiling_covers(&c, ".np.ac.playstation.net"));
	CHECK(!op_ceiling_covers(&c, "xplaystation.net"));
	CHECK(!op_ceiling_covers(&c, "nintendo.net"));   /* wiiu family, not ps3 */

	/* Flipped bit in payload -> rejected */
	snprintf(flipped, sizeof(flipped), "%s", ENV_V3);
	flipped[20] = (flipped[20] == 'a') ? 'b' : 'a';
	CHECK(!op_ceiling_verify(flipped, strlen(flipped), &c, err, sizeof(err)));

	/* Flipped bit in signature -> rejected */
	snprintf(flipped, sizeof(flipped), "%s", ENV_V3);
	{
		char *sp = strstr(flipped, "\"sig\":\"");
		CHECK(sp != NULL);
		if (sp) sp[10] = (sp[10] == 'A') ? 'B' : 'A';
	}
	CHECK(!op_ceiling_verify(flipped, strlen(flipped), &c, err, sizeof(err)));

	/* Unpinned keyid & wrong signing key -> rejected */
	CHECK(!op_ceiling_verify(ENV_V3_UNPINNED, strlen(ENV_V3_UNPINNED), &c, err, sizeof(err)));
	CHECK(!op_ceiling_verify(ENV_V3_OTHER_SIG, strlen(ENV_V3_OTHER_SIG), &c, err, sizeof(err)));

	/* Malformed family on another platform (wiiu: ".com") rejects whole envelope */
	CHECK(!op_ceiling_verify(ENV_V4_BAD, strlen(ENV_V4_BAD), &c, err, sizeof(err)));
	CHECK(strstr(err, "malformed") != NULL);

	/* Trailing garbage / truncated JSON rejected */
	snprintf(flipped, sizeof(flipped), "%s trailing", ENV_V3);
	CHECK(!op_ceiling_verify(flipped, strlen(flipped), &c, err, sizeof(err)));
	CHECK(!op_ceiling_verify(ENV_V3, 40, &c, err, sizeof(err)));

	/* Profile filtering against verified v3 ceiling */
	CHECK(op_ceiling_verify(ENV_V3, strlen(ENV_V3), &c, err, sizeof(err)));
	{
		catcher_list l;
		CHECK(op_profile_filter(PROFILE_PS3, strlen(PROFILE_PS3), &c, &l,
					dropped, sizeof(dropped), err, sizeof(err)));
		CHECK(l.ip[0] == 145 && l.ip[1] == 241 && l.ip[2] == 199 && l.ip[3] == 19);
		CHECK(catcher_family_count(&l) == 5);   /* 4 families + 1 exact */
		CHECK(l.n == 6);                       /* + 1 never entry */
		CHECK(strstr(dropped, ".outside.example") != NULL);
		CHECK(strstr(dropped, ".com") != NULL);
		CHECK(strstr(dropped, "evil.example.org") != NULL);
		CHECK(catcher_match(&l, "b0.ww.np.dl.playstation.net") < 0);
		CHECK(catcher_match(&l, "a0.ww.np.dl.playstation.net") >= 0);
		CHECK(catcher_match(&l, "auth.playstation.net") >= 0);
		CHECK(catcher_match(&l, "evil.example.org") < 0);

		/* Wrong platform, wrong version, zero surviving entries, invalid IP -> rejected */
		const char *p_switch = "{\"version\":1,\"platform\":\"switch\",\"server\":{\"address\":\"145.241.199.19\"},\"redirect\":{\"suffixes\":[\".playstation.net\"]}}";
		const char *p_v2 = "{\"version\":2,\"platform\":\"ps3\",\"server\":{\"address\":\"145.241.199.19\"},\"redirect\":{\"suffixes\":[\".playstation.net\"]}}";
		const char *p_none = "{\"version\":1,\"platform\":\"ps3\",\"server\":{\"address\":\"145.241.199.19\"},\"redirect\":{\"suffixes\":[\".outside.example\"]}}";
		const char *p_badip = "{\"version\":1,\"platform\":\"ps3\",\"server\":{\"address\":\"0.0.0.0\"},\"redirect\":{\"suffixes\":[\".playstation.net\"]}}";
		CHECK(!op_profile_filter(p_switch, strlen(p_switch), &c, &l, dropped, sizeof(dropped), err, sizeof(err)));
		CHECK(!op_profile_filter(p_v2, strlen(p_v2), &c, &l, dropped, sizeof(dropped), err, sizeof(err)));
		CHECK(!op_profile_filter(p_none, strlen(p_none), &c, &l, dropped, sizeof(dropped), err, sizeof(err)));
		CHECK(!op_profile_filter(p_badip, strlen(p_badip), &c, &l, dropped, sizeof(dropped), err, sizeof(err)));
	}

	op_ceiling_keys = orig_keys;
	op_ceiling_key_count = orig_count;
}

static void test_catchcache_roundtrip(void)
{
	catchcache_t in, out;
	char buf[CATCHCACHE_MAX_SIZE];
	int n;

	memset(&in, 0, sizeof(in));
	in.version = 18;
	in.fetched = 1794344630ULL;
	snprintf(in.source, sizeof(in.source), "fetched");
	in.list.ip[0] = 145; in.list.ip[1] = 241; in.list.ip[2] = 199; in.list.ip[3] = 19;
	CHECK(catcher_add(&in.list, CATCHER_FAMILY, ".playstation.net", 16));
	CHECK(catcher_add(&in.list, CATCHER_EXACT, "auth.playstation.net", 20));
	CHECK(catcher_add(&in.list, CATCHER_NEVER, "b0.ww.np.dl.playstation.net", 27));

	n = catchcache_serialize(&in, buf, (int)sizeof(buf));
	CHECK(n > 0);
	CHECK(catchcache_parse(buf, n, 18, &out) == 1);
	CHECK(out.version == 18);
	CHECK(out.fetched == 1794344630ULL);
	CHECK(strcmp(out.source, "fetched") == 0);
	CHECK(out.list.ip[0] == 145 && out.list.ip[3] == 19);
	CHECK(out.list.n == 3);
	CHECK(catcher_family_count(&out.list) == 2);
	CHECK(catcher_match(&out.list, "native-ps3.np.ac.playstation.net") >= 0);
	CHECK(catcher_match(&out.list, "b0.ww.np.dl.playstation.net") < 0);
	CHECK(catcher_match(&out.list, "jellyfin.lan") < 0);

	/* Rollback rejected (min_version = 19 > 18) */
	CHECK(catchcache_parse(buf, n, 19, &out) == 0);

	/* Corrupted byte fails checksum */
	buf[n / 2] ^= 1;
	CHECK(catchcache_parse(buf, n, 1, &out) == 0);
	buf[n / 2] ^= 1;

	/* Truncated file rejected */
	CHECK(catchcache_parse(buf, n - 12, 1, &out) == 0);

	/* Trailing garbage after checksum rejected */
	{
		char bad[CATCHCACHE_MAX_SIZE + 32];
		snprintf(bad, sizeof(bad), "%sfamily extra.com\n", buf);
		CHECK(catchcache_parse(bad, (int)strlen(bad), 1, &out) == 0);
	}

	/* Never-only list refused at serialize time */
	{
		catchcache_t never_only;
		memset(&never_only, 0, sizeof(never_only));
		never_only.version = 18;
		snprintf(never_only.source, sizeof(never_only.source), "fetched");
		never_only.list.ip[0] = 145; never_only.list.ip[1] = 241;
		never_only.list.ip[2] = 199; never_only.list.ip[3] = 19;
		CHECK(catcher_add(&never_only.list, CATCHER_NEVER, "b0.ww.np.dl.playstation.net", 27));
		CHECK(catchcache_serialize(&never_only, buf, (int)sizeof(buf)) == 0);
	}
}

static void test_rollback_and_source_order(const char *work_root)
{
	char data_dir[256], bundle_dir[256];
	const op_pinned_key *orig_keys = op_ceiling_keys;
	int orig_count = op_ceiling_key_count;
	const char *orig_data = op_data_dir;
	const char *orig_bundle = op_bundle_dir;
	op_ceiling c;
	catchcache_t compiled, active, cached;
	char err[256], dropped[256];

	snprintf(data_dir, sizeof(data_dir), "%s/data", work_root);
	snprintf(bundle_dir, sizeof(bundle_dir), "%s/bundle", work_root);
	mkdir(data_dir, 0755);
	mkdir(bundle_dir, 0755);

	op_ceiling_keys = &test_key;
	op_ceiling_key_count = 1;
	op_data_dir = data_dir;
	op_bundle_dir = bundle_dir;

	/* Custom compiled fallback v1 for deterministic test version ordering */
	memset(&compiled, 0, sizeof(compiled));
	compiled.version = 1;
	compiled.fetched = 0;
	snprintf(compiled.source, sizeof(compiled.source), "compiled");
	compiled.list.ip[0] = 145; compiled.list.ip[1] = 241;
	compiled.list.ip[2] = 199; compiled.list.ip[3] = 19;
	CHECK(catcher_add(&compiled.list, CATCHER_FAMILY, ".playstation.net", 16));

	/* 1. Empty state: no fetched cache, no bundle -> falls back to compiled */
	clean_dir(data_dir);
	clean_dir(bundle_dir);
	CHECK(!op_ceiling_load_cached(&c, err, sizeof(err)) && err[0] == '\0');
	CHECK(op_list_resolve(&compiled, &active, dropped, sizeof(dropped), err, sizeof(err)));
	CHECK(strcmp(active.source, "compiled") == 0 && active.version == 1 && active.fetched == 0);
	CHECK(op_list_read_cache(1, &cached) && strcmp(cached.source, "compiled") == 0);

	/* 2. Bundled signed ceiling + profile (offline) -> verifies on-console, uses bundled */
	write_file(bundle_dir, "ceiling.json", ENV_V3);
	write_file(bundle_dir, "profile-ps3.json", PROFILE_PS3);
	CHECK(op_list_resolve(&compiled, &active, dropped, sizeof(dropped), err, sizeof(err)));
	CHECK(strcmp(active.source, "bundled") == 0 && active.version == 3 && active.fetched == 0);
	CHECK(op_ceiling_highest_accepted() == 3);
	CHECK(op_list_read_cache(3, &cached) && strcmp(cached.source, "bundled") == 0);

	/* 3. Tampered bundled ceiling falls back to compiled when no fetched cache exists */
	clean_dir(data_dir);
	write_file(bundle_dir, "ceiling.json", ENV_V3_OTHER_SIG);
	CHECK(op_list_resolve(&compiled, &active, dropped, sizeof(dropped), err, sizeof(err)));
	CHECK(strcmp(active.source, "compiled") == 0 && active.version == 1);

	/* Restore valid v3 bundle */
	write_file(bundle_dir, "ceiling.json", ENV_V3);

	/* 4. Accept fetched ceiling v3 + profile -> source=fetched, timestamp persisted */
	clean_dir(data_dir);
	CHECK(op_list_apply_fetched(ENV_V3, strlen(ENV_V3), PROFILE_PS3, strlen(PROFILE_PS3),
				    1794344630ULL, 100u, &compiled, &active,
				    dropped, sizeof(dropped), err, sizeof(err)));
	CHECK(strcmp(active.source, "fetched") == 0 && active.version == 3 && active.fetched == 1794344630ULL);
	CHECK(op_ceiling_highest_accepted() == 3);
	CHECK(op_list_read_cache(3, &cached) && strcmp(cached.source, "fetched") == 0 &&
	      cached.fetched == 1794344630ULL);

	/* 5. Rollback to v2 rejected both on op_ceiling_accept and on disk swap */
	CHECK(!op_ceiling_accept(ENV_V2, strlen(ENV_V2), &c, err, sizeof(err)));
	CHECK(strstr(err, "older") != NULL);
	write_file(data_dir, "ceiling.json", ENV_V2);
	CHECK(!op_ceiling_load_cached(&c, err, sizeof(err)) && strstr(err, "older") != NULL);
	write_file(data_dir, "ceiling.json", ENV_V3);
	CHECK(op_ceiling_load_cached(&c, err, sizeof(err)) && c.version == 3);

	/* 6. Failed fetch (bad sig / rollback / broken profile) NEVER shrinks existing fetched list */
	CHECK(!op_list_apply_fetched(ENV_V2, strlen(ENV_V2), "{\"bad\":true}", 12,
				     1794370000ULL, 101u, &compiled, &active,
				     dropped, sizeof(dropped), err, sizeof(err)));
	CHECK(strcmp(active.source, "fetched") == 0 && active.version == 3 && active.fetched == 1794344630ULL);
	CHECK(op_list_read_cache(3, &cached) && strcmp(cached.source, "fetched") == 0 &&
	      cached.fetched == 1794344630ULL);

	/* 7. Offline resolve with existing fetched v3 + bundled v3 keeps fetched v3 */
	CHECK(op_list_resolve(&compiled, &active, dropped, sizeof(dropped), err, sizeof(err)));
	CHECK(strcmp(active.source, "fetched") == 0 && active.version == 3 && active.fetched == 1794344630ULL);

	/* 8. Newer fetched v5 advances monotonic version to 5 and updates IP + extra family */
	CHECK(op_list_apply_fetched(ENV_V5, strlen(ENV_V5), PROFILE_PS3_V5, strlen(PROFILE_PS3_V5),
				    1794380000ULL, 200u, &compiled, &active,
				    dropped, sizeof(dropped), err, sizeof(err)));
	CHECK(strcmp(active.source, "fetched") == 0 && active.version == 5 && active.fetched == 1794380000ULL);
	CHECK(op_ceiling_highest_accepted() == 5);
	CHECK(active.list.ip[0] == 198 && active.list.ip[3] == 42);
	CHECK(catcher_match(&active.list, "api.extra-ps3.example") >= 0);
	/* Now v3 is rejected as a rollback */
	CHECK(!op_ceiling_accept(ENV_V3, strlen(ENV_V3), &c, err, sizeof(err)));
	CHECK(strstr(err, "older") != NULL);

	clean_dir(data_dir);
	clean_dir(bundle_dir);
	rmdir(data_dir);
	rmdir(bundle_dir);

	op_ceiling_keys = orig_keys;
	op_ceiling_key_count = orig_count;
	op_data_dir = orig_data;
	op_bundle_dir = orig_bundle;
}

static void test_refresh_cadence(void)
{
	unsigned int seed;
	op_list_meta m;
	op_refresh_reason r;

	/* Jitter bounds: 6h +/- 10% -> [19440, 23760] seconds */
	for (seed = 0; seed < 5000; seed += 13) {
		unsigned long long iv = op_refresh_interval_secs(seed);
		CHECK(iv >= 19440ULL && iv <= 23760ULL);
	}

	/* Offline never refreshes */
	memset(&m, 0, sizeof(m));
	CHECK(!op_list_needs_refresh(1794344630ULL, false, false, &m, &r));
	CHECK(r == OP_REFRESH_NONE);

	/* No fetched cache yet -> immediate refresh when online */
	CHECK(op_list_needs_refresh(1794344630ULL, true, false, &m, &r));
	CHECK(r == OP_REFRESH_NO_CACHE);

	/* Fresh fetched cache (< next_refresh) -> skip */
	m.fetched = 1794344630ULL;
	m.next_refresh = m.fetched + 21600ULL;
	m.version = 18;
	snprintf(m.source, sizeof(m.source), "fetched");
	m.was_offline = false;
	CHECK(!op_list_needs_refresh(m.fetched + 3600ULL, true, false, &m, &r));
	CHECK(r == OP_REFRESH_NONE);

	/* Stale (>= next_refresh) -> 6h refresh */
	CHECK(op_list_needs_refresh(m.next_refresh, true, false, &m, &r));
	CHECK(r == OP_REFRESH_STALE);
	CHECK(op_list_needs_refresh(m.next_refresh + 100ULL, true, false, &m, &r));
	CHECK(r == OP_REFRESH_STALE);

	/* Reconnect (was_offline == true) refreshes immediately even 10 s after last fetch */
	m.was_offline = true;
	CHECK(op_list_needs_refresh(m.fetched + 10ULL, true, false, &m, &r));
	CHECK(r == OP_REFRESH_RECONNECT);
	m.was_offline = false;

	/* Clock moved backwards -> refresh */
	CHECK(op_list_needs_refresh(m.fetched - 600ULL, true, false, &m, &r));
	CHECK(r == OP_REFRESH_CLOCK_BACK);

	/* Forced refresh */
	CHECK(op_list_needs_refresh(m.fetched + 10ULL, true, true, &m, &r));
	CHECK(r == OP_REFRESH_FORCED);
}

static void test_status_formatting(void)
{
	char line[200], ts[40];

	op_format_fetched_time(0, ts, sizeof(ts));
	CHECK(strcmp(ts, "never") == 0);

	/* 1794344630 = 2026-11-10 21:03:50 UTC */
	op_format_fetched_time(1794344630ULL, ts, sizeof(ts));
	CHECK(strcmp(ts, "2026-11-10 21:03 UTC") == 0);

	op_format_catcher_line(true, true, "on", 18, 4, 1794344630ULL, "fetched", 12, 34, line, sizeof(line));
	CHECK(strcmp(line, "on, 4 families (list v18, fetched 2026-11-10 21:03 UTC, fetched)") == 0);

	op_format_catcher_line(true, true, "on", 18, 4, 0, "bundled", 0, 0, line, sizeof(line));
	CHECK(strcmp(line, "on, 4 families (list v18, fetched never, bundled)") == 0);

	op_format_catcher_line(true, true, "on", 18, 4, 0, "compiled", 0, 0, line, sizeof(line));
	CHECK(strcmp(line, "on, 4 families (list v18, fetched never, compiled)") == 0);

	op_format_catcher_line(false, false, "", 0, 0, 0, "", 0, 0, line, sizeof(line));
	CHECK(strcmp(line, "off (not installed)") == 0);

	op_format_catcher_line(true, false, "", 0, 0, 0, "", 0, 0, line, sizeof(line));
	CHECK(strcmp(line, "not run yet") == 0);

	op_format_catcher_line(true, true, "off - kill switch openpak_nohook", 18, 4, 0, "compiled", 0, 0, line, sizeof(line));
	CHECK(strcmp(line, "off - kill switch openpak_nohook") == 0);
}

int main(void)
{
	char tmpl[] = "dist/test/ceiling_work_XXXXXX";
	char *work;

	mkdir("dist", 0755);
	mkdir("dist/test", 0755);
	work = mkdtemp(tmpl);
	CHECK(work != NULL);

	test_ed25519();
	test_production_staged_ceiling();
	test_envelope_and_filtering();
	test_catchcache_roundtrip();
	if (work) {
		test_rollback_and_source_order(work);
		rmdir(work);
	}
	test_refresh_cadence();
	test_status_formatting();

	printf(fails ? "ceiling: %d failures\n" : "ceiling: ok\n", fails);
	return fails != 0;
}
