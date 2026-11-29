/*
 * netfetch.h -- PS3 app-side online fetch of the OpenPak signed ceiling and ps3 profile.
 *
 * Fetches from the pinned https://openpak.org origin using libcurl + mbedTLS with the
 * bundled public root CA bundle (USRDIR/cacert.pem, never the OpenPak CA, never through
 * the VSH DNS catcher). Enforces the 6h (+/-10% jitter) and network-reconnect refresh
 * cadence, verifies Ed25519 + rollback monotonicity on-console, and writes the verified
 * /dev_hdd0/openpak/catchlist.dat cache read by the VSH boot plugin.
 */
#ifndef OPENPAK_NETFETCH_H
#define OPENPAK_NETFETCH_H

#include <stdbool.h>
#include "catchcache.h"

/* Checks network connectivity and refreshes the signed ceiling + ps3 profile if due
 * (first fetch, >= 6h +/-10% since last fetch, offline->online reconnect, clock moved
 * backwards, or force == true). Always ensures /dev_hdd0/openpak/catchlist.dat is
 * synchronized with the best verified list (fetched -> bundled -> compiled fallback).
 *
 * Returns true if a fresh network fetch succeeded; false if skipped (already fresh),
 * offline, or failed (keeping the last verified cache intact).
 * note gets a short one-line summary for diagnostics/UI. */
bool op_network_refresh(bool force, catchcache_t *active_out, char *note, int notelen);

#endif
