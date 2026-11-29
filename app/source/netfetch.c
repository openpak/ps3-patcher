/*
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * netfetch.c -- PS3 app-side HTTPS fetch for the OpenPak signed ceiling + ps3 profile.
 */
#include "netfetch.h"
#include "ceiling.h"
#include "patcher.h"

#include <sys/time.h>
#include <curl/curl.h>
#include <net/net.h>
#include <net/netctl.h>
#include <sysmodule/sysmodule.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef OPENPAK_VERSION
#define OPENPAK_VERSION "dev"
#endif

/* Bootstrap rule (docs/signed-ceiling.md): pinned openpak.org origin, normal public TLS
 * trust (USRDIR/cacert.pem), never a URL from the profile, never the OpenPak CA. */
#define OP_CEILING_URL "https://openpak.org/api/v1/network/ceiling"
#define OP_PROFILE_URL "https://openpak.org/api/v1/network/profile?platform=ps3"
#define OP_CACERT_PATH OPENPAK_USRDIR "/cacert.pem"

typedef struct {
	char *data;
	size_t len;
	size_t max;
	bool overflow;
} http_body;

static size_t collect_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
	http_body *b = (http_body *)userdata;
	size_t add = size * nmemb;
	char *grown;

	if (add == 0) return 0;
	if (b->len + add > b->max) {
		b->overflow = true;
		return 0;
	}
	grown = realloc(b->data, b->len + add + 1);
	if (!grown) return 0;
	b->data = grown;
	memcpy(b->data + b->len, ptr, add);
	b->len += add;
	b->data[b->len] = '\0';
	return add;
}

static char *http_get_pinned(const char *url, size_t max, size_t *len_out, char *err, int errlen)
{
	http_body b = { NULL, 0, max, false };
	CURL *c;
	CURLcode rc;
	long status = 0;

	if (len_out) *len_out = 0;
	c = curl_easy_init();
	if (!c) {
		snprintf(err, (size_t)errlen, "could not start HTTPS request");
		return NULL;
	}
	curl_easy_setopt(c, CURLOPT_URL, url);
	curl_easy_setopt(c, CURLOPT_USERAGENT, "ps3-patcher/" OPENPAK_VERSION);
	curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, collect_cb);
	curl_easy_setopt(c, CURLOPT_WRITEDATA, &b);
	curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 2L);
	curl_easy_setopt(c, CURLOPT_TIMEOUT, 4L);
	curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
	curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
	curl_easy_setopt(c, CURLOPT_CAINFO, OP_CACERT_PATH);
	curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);

	rc = curl_easy_perform(c);
	curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(c);

	if (rc != CURLE_OK || status != 200 || !b.data) {
		if (b.overflow)
			snprintf(err, (size_t)errlen, "answer larger than %zu bytes", max);
		else if (rc != CURLE_OK)
			snprintf(err, (size_t)errlen, "%s", curl_easy_strerror(rc));
		else
			snprintf(err, (size_t)errlen, "HTTP %ld", status);
		free(b.data);
		return NULL;
	}
	if (len_out) *len_out = b.len;
	return b.data;
}

static bool net_up(bool *loaded_net, bool *loaded_netctl, bool *net_inited, bool *ctl_inited)
{
	s32 st = NET_CTL_STATE_Disconnected;
	s32 r;

	*loaded_net = false;
	*loaded_netctl = false;
	*net_inited = false;
	*ctl_inited = false;

	r = sysModuleLoad(SYSMODULE_NET);
	if (r == SYSMODULE_OK) *loaded_net = true;
	else if (r != (s32)SYSMODULE_ERR_DUPLICATE) return false;

	r = sysModuleLoad(SYSMODULE_NETCTL);
	if (r == SYSMODULE_OK) *loaded_netctl = true;
	else if (r != (s32)SYSMODULE_ERR_DUPLICATE) return false;

	if (netInitialize() == 0) *net_inited = true;
	if (netCtlInit() == 0) *ctl_inited = true;
	if (netCtlGetState(&st) != 0) return false;
	return st == NET_CTL_STATE_IPObtained;
}

static void net_down(bool loaded_net, bool loaded_netctl, bool net_inited, bool ctl_inited)
{
	if (ctl_inited) netCtlTerm();
	if (net_inited) netDeinitialize();
	if (loaded_netctl) sysModuleUnload(SYSMODULE_NETCTL);
	if (loaded_net) sysModuleUnload(SYSMODULE_NET);
}

bool op_network_refresh(bool force, catchcache_t *active_out, char *note, int notelen)
{
	op_list_meta meta;
	op_refresh_reason reason = OP_REFRESH_NONE;
	catchcache_t resolved;
	bool loaded_net = false, loaded_netctl = false, net_inited = false, ctl_inited = false;
	bool online;
	unsigned long long now = (unsigned long long)time(NULL);
	char err[200] = "", dropped[200] = "";
	char cerr[160] = "", perr[160] = "";
	char *cenv = NULL, *pjson = NULL;
	size_t clen = 0, plen = 0;
	bool fetched_ok = false;

	if (note && notelen > 0) note[0] = '\0';
	op_list_meta_load(&meta);

	online = net_up(&loaded_net, &loaded_netctl, &net_inited, &ctl_inited);
	if (!online) {
		/* Record offline state so the next online launch triggers a reconnect refresh. */
		if (!meta.was_offline) {
			meta.was_offline = true;
			op_list_meta_save(&meta, NULL, 0);
		}
		op_list_resolve(NULL, &resolved, dropped, sizeof(dropped), err, sizeof(err));
		if (active_out) *active_out = resolved;
		if (note && notelen > 0)
			snprintf(note, (size_t)notelen, "offline: using %s list v%d",
				 resolved.source, resolved.version);
		op_log("netfetch: offline; using %s v%d (%d families)%s%s",
		       resolved.source, resolved.version, catcher_family_count(&resolved.list),
		       err[0] ? "; " : "", err);
		net_down(loaded_net, loaded_netctl, net_inited, ctl_inited);
		return false;
	}

	if (!op_list_needs_refresh(now, true, force, &meta, &reason)) {
		op_list_resolve(NULL, &resolved, dropped, sizeof(dropped), err, sizeof(err));
		if (active_out) *active_out = resolved;
		if (note && notelen > 0)
			snprintf(note, (size_t)notelen, "list v%d fresh (%s)",
				 resolved.version, resolved.source);
		op_log("netfetch: skipped (%s); active %s v%d",
		       op_refresh_reason_str(reason), resolved.source, resolved.version);
		net_down(loaded_net, loaded_netctl, net_inited, ctl_inited);
		return false;
	}

	op_log("netfetch: refreshing (%s)", op_refresh_reason_str(reason));
	curl_global_init(CURL_GLOBAL_DEFAULT);
	cenv = http_get_pinned(OP_CEILING_URL, OP_ENVELOPE_MAX, &clen, cerr, sizeof(cerr));
	if (!cenv) op_log("netfetch: ceiling fetch failed: %s", cerr);
	pjson = http_get_pinned(OP_PROFILE_URL, OP_PROFILE_MAX, &plen, perr, sizeof(perr));
	if (!pjson) op_log("netfetch: profile fetch failed: %s", perr);
	curl_global_cleanup();
	net_down(loaded_net, loaded_netctl, net_inited, ctl_inited);

	fetched_ok = op_list_apply_fetched(cenv, clen, pjson, plen, now,
					   (unsigned int)(now ^ (now >> 16)),
					   NULL, &resolved, dropped, sizeof(dropped),
					   err, sizeof(err));
	free(cenv);
	free(pjson);

	if (active_out) *active_out = resolved;
	if (dropped[0])
		op_log("netfetch: dropped out-of-ceiling entries: %s", dropped);
	if (fetched_ok) {
		op_log("netfetch: verified list v%d (%d families, source=%s)%s%s",
		       resolved.version, catcher_family_count(&resolved.list), resolved.source,
		       err[0] ? "; note: " : "", err);
		if (note && notelen > 0)
			snprintf(note, (size_t)notelen, "refreshed v%d (%d families)",
				 resolved.version, catcher_family_count(&resolved.list));
	} else {
		const char *why = err[0] ? err : (perr[0] ? perr : cerr);
		op_log("netfetch: refresh failed (%s); kept %s list v%d",
		       why[0] ? why : "unknown error", resolved.source, resolved.version);
		if (note && notelen > 0)
			snprintf(note, (size_t)notelen, "refresh failed (%s); kept %s v%d",
				 why[0] ? why : "error", resolved.source, resolved.version);
	}
	return fetched_ok;
}
