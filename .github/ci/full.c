/*
 * full DIR	chmod and an NFSv4 ACL: 512 modes by 8 masks of what named users and
 *		groups are allowed by 8 of what one is denied, a file for each.
 *		Says how often the mode, somebody's access or the ACL is wrong
 *		after chmod, a wider chmod, chown and chgrp to those with ACEs,
 *		the way back, and after the ACL is read and written.
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <err.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	U	2101		/* owner */
#define	A	2106		/* allowed by name */
#define	D	2108		/* denied by name */
#define	G	3100		/* owning group */
#define	S	3200		/* group allowed by name */
#define	NUSER	8
#define	NSTAGE	7

static const struct { uid_t u; int n; gid_t g[2]; const char *name; }
us[NUSER] = {
	{ U, 1, { G }, "owner" }, { U, 2, { G, S }, "owner in S" },
	{ 2102, 1, { G }, "G" }, { A, 1, { 3300 }, "A" },
	{ 2107, 1, { S }, "S" }, { D, 1, { 3300 }, "D" },
	{ D, 1, { S }, "D in S" }, { 2109, 1, { 3300 }, "other" } };
static const char *stages[NSTAGE] = { "chmod", "chmod 0070", "chmod back",
	"chown to A", "chgrp to S", "chown back", "ACL written back" };
static long n[NSTAGE], badmode[NSTAGE], more[NSTAGE], less[NSTAGE];
static long badacl[NSTAGE];
static char acl0[8192], acl1[8192];

#define	NAME	"system.nfs4_acl"
static long len0, len1;

static long
get_acl(const char *p, char *b)
{
	long l = getxattr(p, NAME, b, sizeof (acl0));

	if (l < 0)
		err(1, "getxattr");
	return (l);
}

/* An nfsace4. */
static uint32_t *
ace(uint32_t *q, unsigned type, unsigned flags, unsigned mask, const char *who)
{
	unsigned l = strlen(who);

	*q++ = htonl(type); *q++ = htonl(flags);
	*q++ = htonl(mask); *q++ = htonl(l);
	memset(q, 0, (l + 3) / 4 * 4);
	memcpy(q, who, l);
	return (q + (l + 3) / 4);
}

static void
set_acl(const char *p, int a, int d)
{
	uint32_t buf[64], *q = buf + 1;
#define	B(m)	((m & 4 ? 1 : 0) | (m & 2 ? 6 : 0) | (m & 1 ? 0x20 : 0))

	if (d)
		q = ace(q, 1, 0, B(d), "2108");
	if (a) {
		q = ace(q, 0, 0, B(a), "2106");
		q = ace(q, 0, 0x40, B(a), "3200");
	}
	q = ace(q, 0, 0, 0x1601bf, "OWNER@");
	q = ace(q, 0, 0x40, 0x120081, "GROUP@");
	q = ace(q, 0, 0, 0x120081, "EVERYONE@");
	buf[0] = htonl(3 + !!d + 2 * !!a);
	if (setxattr(p, NAME, buf, (char *)q - (char *)buf, 0))
		err(1, "setxattr");
}

static void
rewrite_acl(const char *p)
{
	if (setxattr(p, NAME, acl0, len0, 0))
		err(1, "setxattr back");
}

static void
show_acl(const char *what, const char *b, long l)
{
	const uint32_t *q = (const uint32_t *)b;
	unsigned i, n;

	(void)l;
	printf("    %s:", what);
	for (i = 0, n = ntohl(*q++); i < n; i++) {
		printf(" %c:%x:%.*s:%x", ntohl(q[0]) ? 'D' : 'A', ntohl(q[1]),
		    (int)ntohl(q[3]), (const char *)&q[4], ntohl(q[2]));
		q += 4 + (ntohl(q[3]) + 3) / 4;
	}
	printf("\n");
}

static int
access_of(int u, const char *p)
{
	int f, r = 0;

	if (setgroups(us[u].n, us[u].g) || setegid(us[u].g[0]) ||
	    seteuid(us[u].u))
		err(1, "become %s", us[u].name);
	if ((f = open(p, O_RDONLY)) >= 0) {
		r |= 4;
		close(f);
	}
	if ((f = open(p, O_WRONLY)) >= 0) {
		r |= 2;
		close(f);
	}
	if (faccessat(AT_FDCWD, p, X_OK, AT_EACCESS) == 0)
		r |= 1;
	if (seteuid(0) || setegid(0))
		err(1, "become root");
	return (r);
}

static void
check(int s, const char *p, int m, int a, int d, const int *want)
{
	struct stat sb;
	int u, r;

	if (stat(p, &sb))
		err(1, "stat");
	n[s]++;
	if ((sb.st_mode & 0777) != (mode_t)m && badmode[s]++ < 4)
		printf("  %s: %03o allow %o deny %o: mode %03o\n", stages[s], m,
		    a, d, sb.st_mode & 0777);
	for (u = 0; u < NUSER; u++) {
		r = access_of(u, p);
		if (r & ~want[u] ? more[s]++ < 4 :
		    want[u] & ~r ? less[s]++ < 4 : 0)
			printf("  %s: %03o allow %o deny %o: %s has %o, not "
			    "%o\n", stages[s], m, a, d, us[u].name, r, want[u]);
	}
}

static void
same_acl(int s, const char *p)
{
	len1 = get_acl(p, acl1);
	badacl[s] += len0 != len1 || memcmp(acl0, acl1, len0);
}

int
main(int argc, char **argv)
{
	char p[256];
	long bad = 0, shown = 0;
	int m, a, d, s, f;

	/* full acl FILE ALLOW DENY: only set the ACL */
	if (argc == 5 && strcmp(argv[1], "acl") == 0) {
		set_acl(argv[2], atoi(argv[3]), atoi(argv[4]));
		return (0);
	}
	if (argc != 2)
		return (2);
	snprintf(p, sizeof (p), "%s/b", argv[1]);
	for (m = 0; m < 512; m++)
	for (a = 0; a < 8; a++)
	for (d = 0; d < 8; d++) {
		int o = m >> 6, g = (m >> 3) & 7, e = m & 7, l = (a & g) | e;

		if ((f = open(p, O_CREAT|O_EXCL|O_RDWR, 0600)) < 0)
			err(1, "open");
		close(f);
		if (chown(p, U, G))
			err(1, "chown");
		set_acl(p, a, d);
		if (chmod(p, m))
			err(1, "chmod");
		check(0, p, m, a, d, (int [NUSER]){ o, o, g, l, l, e & ~d,
		    l & ~d, e });
		len0 = get_acl(p, acl0);

		if (chmod(p, 0070))
			err(1, "chmod");
		check(1, p, 0070, a, d, (int [NUSER]){ 0, 0, 7, a, a, 0,
		    a & ~d, 0 });
		if (chmod(p, m))
			err(1, "chmod");
		same_acl(2, p);
		check(2, p, m, a, d, (int [NUSER]){ o, o, g, l, l, e & ~d,
		    l & ~d, e });

		if (chown(p, A, -1))
			err(1, "chown");
		check(3, p, m, a, d, (int [NUSER]){ g, g, g, o, l, e & ~d,
		    l & ~d, e });
		if (chown(p, -1, S))
			err(1, "chgrp");
		check(4, p, m, a, d, (int [NUSER]){ e, g, e, o, g, e & ~d,
		    g & ~d, e });
		if (chown(p, U, G))
			err(1, "chown");
		same_acl(5, p);
		check(5, p, m, a, d, (int [NUSER]){ o, o, g, l, l, e & ~d,
		    l & ~d, e });

		rewrite_acl(p);
		same_acl(6, p);
		if (badacl[6] > shown && shown < 12) {
			shown = badacl[6];
			printf("  written back: %03o allow %o deny %o\n", m, a, d);
			show_acl("before", acl0, len0);
			show_acl("after", acl1, len1);
		}
		check(6, p, m, a, d, (int [NUSER]){ o, o, g, l, l, e & ~d,
		    l & ~d, e });
		unlink(p);
	}
	for (s = 0; s < NSTAGE; s++) {
		printf("%-17s %ld ACLs, %ld accesses: mode wrong %ld, more than "
		    "wanted %ld, less %ld, ACL not the same %ld\n", stages[s],
		    n[s], n[s] * NUSER * 3, badmode[s], more[s], less[s],
		    badacl[s]);
		bad += badmode[s] + more[s] + less[s] + badacl[s];
	}
	printf("%s: full: %ld bad\n", bad ? "FAIL" : "PASS", bad);
	return (bad != 0);
}
