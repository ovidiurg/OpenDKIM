/*
**  Copyright (c) 2026, The Trusted Domain Project.
**    All rights reserved.
**
**  Regression test for the DKIM-Signature identity parsing
**  (CVE-2026-101277).
**
**  RFC 6376 3.5 allows a quoted-string local part in i= (which may
**  contain an "@") and a fully qualified d= ending in a dot.  The old
**  parser split the AUID at the first "@", declared a valid signature
**  invalid and left the reported algorithm at its default value.
*/

#include "build-config.h"

/* system includes */
#include <sys/types.h>
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <limits.h>

#ifdef USE_GNUTLS
# include <gnutls/gnutls.h>
#endif /* USE_GNUTLS */

/* libopendkim includes */
#include "../dkim.h"
#include "t-testdata.h"

#define	MAXHEADER	4096

static int	pass = 0;
static int	fail = 0;

#define CHECK(desc, expr) do { \
	if (expr) { \
		pass++; \
	} else { \
		fprintf(stderr, "FAIL: %s\n", (desc)); \
		fail++; \
	} \
} while (0)

/*
**  KEYLOOKUP -- never returns a key; the identity checks run first
*/

static DKIM_CBSTAT
keylookup(DKIM *dkim, DKIM_SIGINFO *sig, u_char *buf, size_t buflen)
{
	(void) dkim;
	(void) sig;
	(void) buf;
	(void) buflen;

	return DKIM_CBSTAT_ERROR;
}

/*
**  CHECK_SIG -- verify one signature value and inspect the result
*/

static void
check_sig(DKIM_LIB *lib, const char *desc, const char *sig,
          int expect_domain_error, const char *expect_alg)
{
	DKIM *dkim;
	DKIM_STAT status;
	DKIM_SIGINFO *siginfo;
	char hdr[MAXHEADER + 1];
	const char *alg;
	int err;

	dkim = dkim_verify(lib, (u_char *) "t-test212", NULL, &status);
	if (dkim == NULL)
	{
		fprintf(stderr, "dkim_verify() failed: %d\n", status);
		fail++;
		return;
	}

	snprintf(hdr, sizeof hdr, "DKIM-Signature: %s\r\n", sig);
	(void) dkim_header(dkim, (u_char *) hdr, strlen(hdr));
	(void) dkim_header(dkim, (u_char *) "From: a@attacker.net\r\n",
	                   sizeof "From: a@attacker.net\r\n" - 1);
	(void) dkim_header(dkim, (u_char *) "Subject: test\r\n",
	                   sizeof "Subject: test\r\n" - 1);
	(void) dkim_eoh(dkim);
	(void) dkim_eom(dkim, NULL);

	siginfo = dkim_getsignature(dkim);
	if (siginfo == NULL)
	{
		fprintf(stderr, "%s: no signature found\n", desc);
		fail++;
		dkim_free(dkim);
		return;
	}

	err = dkim_sig_geterror(siginfo);
	alg = (const char *) dkim_sig_getalgorithm(siginfo);

	if (expect_domain_error)
	{
		CHECK(desc, err == DKIM_SIGERROR_DOMAIN);
	}
	else
	{
		CHECK(desc, err != DKIM_SIGERROR_DOMAIN);
		CHECK(desc, alg != NULL && strcmp(alg, expect_alg) == 0);
	}

	dkim_free(dkim);
}

int
main(int argc, char **argv)
{
	DKIM_LIB *lib;

	(void) argc;
	(void) argv;

#ifdef USE_GNUTLS
	(void) gnutls_global_init();
#endif /* USE_GNUTLS */

	lib = dkim_init(NULL, NULL);
	assert(lib != NULL);

	if (dkim_set_key_lookup(lib, keylookup) != DKIM_STAT_OK)
	{
		fprintf(stderr, "dkim_set_key_lookup() failed\n");
		return 2;
	}

	/* a plain identity still works */
	check_sig(lib, "plain i=",
	          "v=1; a=rsa-sha256; c=relaxed/relaxed; d=attacker.net;"
	          " s=sel; i=a@attacker.net; h=from; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	          0, "rsa-sha256");

	/* quoted-string local part containing an "@" */
	check_sig(lib, "quoted i= with @",
	          "v=1; a=rsa-sha256; c=relaxed/relaxed; d=attacker.net;"
	          " s=sel; i=\"x@y\"@attacker.net; h=from; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	          0, "rsa-sha256");

	/* unescaped second "@" */
	check_sig(lib, "two @ in i=",
	          "v=1; a=rsa-sha256; c=relaxed/relaxed; d=attacker.net;"
	          " s=sel; i=x@y@attacker.net; h=from; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	          0, "rsa-sha256");

	/* backslash-escaped "@" */
	check_sig(lib, "escaped @ in i=",
	          "v=1; a=rsa-sha256; c=relaxed/relaxed; d=attacker.net;"
	          " s=sel; i=x\\@y@attacker.net; h=from; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	          0, "rsa-sha256");

	/* fully qualified d= (trailing dot) */
	check_sig(lib, "trailing dot in d=",
	          "v=1; a=rsa-sha256; c=relaxed/relaxed; d=attacker.net.;"
	          " s=sel; i=a@attacker.net; h=from; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	          0, "rsa-sha256");

	/* a real mismatch must still be rejected */
	check_sig(lib, "i= outside d=",
	          "v=1; a=rsa-sha256; c=relaxed/relaxed; d=attacker.net;"
	          " s=sel; i=a@evil.example; h=from; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	          1, NULL);

	dkim_close(lib);

	printf("%s: %d passed, %d failed\n", argv[0], pass, fail);

	return (fail == 0 ? 0 : 1);
}
