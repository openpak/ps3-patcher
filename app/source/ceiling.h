/*
 * ceiling.h -- on-console OpenPak signed redirect ceiling, PS3 profile filtering,
 * rollback protection, verified catchlist cache, 6h/reconnect refresh cadence,
 * and status-line formatting.
 *
 * Portable C with zero external library dependencies: compiles identically into the
 * PS3 Patcher app (PSL1GHT/ppu-gcc) and the host unit test suite (tools/test_ceiling.c).
 */
#ifndef OPENPAK_CEILING_H
#define OPENPAK_CEILING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "catcher.h"
#include "catchcache.h"

#define OP_CEILING_MAX       64
#define OP_FAMILY_MAX        128
#define OP_ENVELOPE_MAX      (64 * 1024)
#define OP_PROFILE_MAX       (256 * 1024)

#define OP_REFRESH_BASE_SECS (6ULL * 3600ULL)   /* 21600 s = 6 hours */
#define OP_REFRESH_JITTER    2160ULL            /* +/- 10% -> 19440..23760 s */

typedef struct {
	long long version;                                 /* > 0 when verified; 0 = none */
	int count;                                         /* ps3 families */
	char families[OP_CEILING_MAX][OP_FAMILY_MAX];      /* ".playstation.net", ... */
} op_ceiling;

typedef struct {
	const char *keyid;   /* 64-char hex sha256 of the raw 32-byte public key */
	uint8_t pub[32];
} op_pinned_key;

typedef struct {
	unsigned long long fetched;       /* unix epoch seconds of last successful fetch (0 = never) */
	unsigned long long next_refresh;  /* unix epoch seconds when next 6h+jitter refresh is due */
	int version;                      /* ceiling version associated with last refresh */
	char source[16];                  /* "fetched" | "bundled" | "compiled" */
	bool was_offline;                 /* true if a prior launch/check saw no network (triggers reconnect refresh) */
} op_list_meta;

typedef enum {
	OP_REFRESH_NONE = 0,
	OP_REFRESH_NO_CACHE,       /* no fetched list yet (running on bundled/compiled fallback) */
	OP_REFRESH_STALE,          /* >= 6h (+/-10% jitter) elapsed since last fetch */
	OP_REFRESH_RECONNECT,      /* transitioned offline -> online */
	OP_REFRESH_CLOCK_BACK,     /* console clock moved backwards before fetched timestamp */
	OP_REFRESH_FORCED,         /* explicit refresh requested */
} op_refresh_reason;

/* Pinned ceiling public keys (default: OpenPak production key). Host tests may override. */
extern const op_pinned_key *op_ceiling_keys;
extern int op_ceiling_key_count;

/* Data and bundle directories. Default to /dev_hdd0/openpak and /dev_hdd0/game/OPNP00001/USRDIR. */
extern const char *op_data_dir;
extern const char *op_bundle_dir;

/* Family & ceiling matching rules (docs/signed-ceiling.md). */
bool op_family_valid(const char *family);
bool op_ceiling_covers(const op_ceiling *c, const char *name);

/* Verifies a signed ceiling JSON envelope against op_ceiling_keys and extracts ps3 families.
 * Rejects the whole envelope if any signature fails, keyid is unpinned, or any family on any
 * platform is malformed. */
bool op_ceiling_verify(const char *envelope, size_t len, op_ceiling *out,
		       char *err, int errlen);

/* Highest ceiling version ever accepted (from <op_data_dir>/ceiling.version; 0 if absent). */
long long op_ceiling_highest_accepted(void);

/* Re-verifies <op_data_dir>/ceiling.json and checks version >= highest accepted.
 * When the file is simply absent, returns false with err[0] == '\0'. */
bool op_ceiling_load_cached(op_ceiling *out, char *err, int errlen);

/* Verifies freshly fetched ceiling envelope, enforces version >= highest accepted (rollback
 * protection), and persists ceiling.json then ceiling.version atomically. */
bool op_ceiling_accept(const char *envelope, size_t len, op_ceiling *out,
		       char *err, int errlen);

/* Parses a PS3 network profile JSON and filters suffixes/exacts through ceiling c.
 * Out-of-ceiling entries are dropped one by one and listed in dropped; never entries are kept.
 * Returns false only if the profile is malformed, wrong platform/version, or leaves 0 catchable entries. */
bool op_profile_filter(const char *json, size_t len, const op_ceiling *c,
		       catcher_list *out_list, char *dropped, int droppedlen,
		       char *err, int errlen);

/* Refresh metadata (<op_data_dir>/list.meta). */
bool op_list_meta_load(op_list_meta *m);
bool op_list_meta_save(const op_list_meta *m, char *err, int errlen);

/* 6h +/- 10% jitter interval in seconds: [19440, 23760]. */
unsigned long long op_refresh_interval_secs(unsigned int seed);

/* Decides whether a network refresh should run now. */
bool op_list_needs_refresh(unsigned long long now, bool online, bool force,
			   const op_list_meta *meta, op_refresh_reason *reason);
const char *op_refresh_reason_str(op_refresh_reason r);

/* Verified cache (<op_data_dir>/catchlist.dat) read/write + compiled fallback helper. */
bool op_list_write_cache(const catchcache_t *c, char *err, int errlen);
bool op_list_read_cache(int min_version, catchcache_t *out);
void op_list_compiled_fallback(catchcache_t *out);

/* Resolves the best verified list in source order: fetched -> bundled -> compiled fallback.
 * Re-verifies Ed25519 signatures and rollback monotonicity on cached and bundled envelopes,
 * writes <op_data_dir>/catchlist.dat atomically, and fills out. */
bool op_list_resolve(const catchcache_t *compiled, catchcache_t *out,
		     char *dropped, int droppedlen, char *err, int errlen);

/* Applies freshly fetched ceiling and/or profile bytes. Never overwrites or shrinks a valid
 * cached list if verification or filtering fails. On success updates ceiling.json, ceiling.version,
 * profile.json, list.meta and catchlist.dat atomically. */
bool op_list_apply_fetched(const char *ceiling_env, size_t ceiling_len,
			   const char *profile_json, size_t profile_len,
			   unsigned long long now, unsigned int jitter_seed,
			   const catchcache_t *compiled, catchcache_t *out,
			   char *dropped, int droppedlen, char *err, int errlen);

/* Status-screen formatting:
 *   fetched time: "YYYY-MM-DD HH:MM UTC" or "never"
 *   catcher line: "on, N families (list vX, fetched <time>, source)" when active. */
void op_format_fetched_time(unsigned long long epoch, char *out, size_t out_len);
void op_format_catcher_line(bool plugin_listed, bool catcher_ran, const char *state,
			    int version, int families, unsigned long long fetched,
			    const char *source, unsigned caught, unsigned passed,
			    char *out, size_t out_len);

/* Portable file helpers (used by ceiling.c and host tests). */
char *op_read_file(const char *path, size_t max, size_t *len_out);
bool op_write_file_atomic(const char *path, const void *data, size_t len,
			  char *err, int errlen);

#endif
