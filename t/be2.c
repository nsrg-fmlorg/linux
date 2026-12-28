/*
 * Files with several segments on a big-endian host: holes, writes into them,
 * collapsed and inserted ranges. Runs as init with an NTFS volume on /dev/vda
 * that has an empty file "n" and a sparse file "sp" made by ntfs-3g.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>

#define C	4096
#define N	900

static unsigned char *want;
static long len;

static const char *say(long r)
{
	return r < 0 ? strerror(errno) : "ok";
}

static void pat(unsigned char *b, int i, int gen)
{
	unsigned int x = i * 2654435761u + gen * 40503u + 1;
	int k;

	for (k = 0; k < C; k++) {
		x = x * 1103515245u + 12345u;
		b[k] = x >> 16;
	}
}

static void remount(void)
{
	sync();
	printf("## umount: %s\n", say(umount("/m")));
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "sparse")));
}

/* Does the file read as expected, now and after a new mount? */
static void chk(const char *p, const char *what)
{
	static unsigned char b[C];
	int round, fd;
	long i, r, bad;
	struct stat st;

	for (round = 0; round < 2; round++) {
		fd = open(p, O_RDONLY);
		bad = -1;
		if (fd < 0 || fstat(fd, &st)) {
			printf("## FAIL %s, %s: %s\n", p, what, strerror(errno));
		} else {
			for (i = 0; i < len && bad < 0; i += C) {
				r = pread(fd, b, C, i);
				if (r != C || memcmp(b, want + i, C))
					bad = i / C;
			}
			printf("## %s %s, %s%s: size %ld for %ld, first wrong cluster %ld\n",
			       bad < 0 && st.st_size == len ? "PASS" : "FAIL", p, what,
			       round ? ", after a new mount" : "", (long)st.st_size, len, bad);
		}
		if (fd >= 0)
			close(fd);
		if (!round)
			remount();
	}
}

/* Clusters of the file and of another one in turn, so that each is a run. */
static void build(const char *p, const char *other, int backwards)
{
	static unsigned char b[C];
	int f = open(p, O_WRONLY | O_TRUNC), g = open(other, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	int k, i;
	long r = 0;

	for (k = 0; k < N && r >= 0; k++) {
		i = backwards ? N - 1 - k : k;
		pat(b, i, 0);
		memcpy(want + (long)i * C, b, C);
		r = pwrite(f, b, C, (long)i * C);
		if (r >= 0)
			r = pwrite(g, b, C, (long)i * C);
		if (r >= 0)
			r = fsync(f) | fsync(g);
	}
	len = (long)N * C;
	printf("## %d clusters of %s, %s: %s\n", N, p, backwards ? "from the end" : "from the start", say(r));
	close(f);
	close(g);
}

static void falloc(const char *p, int mode, const char *name, long at, long n)
{
	int fd = open(p, O_RDWR);
	long r = fallocate(fd, mode, at * C, n * C);

	printf("## %s %ld clusters at %ld of %s: %s\n", name, n, at, p, say(r));
	close(fd);
	if (r)
		return;
	if (mode == FALLOC_FL_COLLAPSE_RANGE) {
		memmove(want + at * C, want + (at + n) * C, len - (at + n) * C);
		len -= n * C;
	} else if (mode == FALLOC_FL_INSERT_RANGE) {
		memmove(want + (at + n) * C, want + at * C, len - at * C);
		memset(want + at * C, 0, n * C);
		len += n * C;
	} else {
		memset(want + at * C, 0, n * C);
	}
}

/* Holes of 32 clusters one after the other, and each second cluster of a hole written again. */
static void holes(const char *p)
{
	static unsigned char b[C];
	long o, i, r, bad = 0, done = 0;
	int fd;

	for (o = 0; o + 32 <= N; o += 32) {
		fd = open(p, O_RDWR);
		r = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, o * C, 32 * C);
		if (!r)
			memset(want + o * C, 0, 32 * C);
		else
			bad++;
		for (i = o + 1; i < o + 32; i += 2) {
			pat(b, i, 1);
			r = pwrite(fd, b, C, i * C);
			if (r == C) {
				memcpy(want + i * C, b, C);
				done++;
			} else {
				if (bad++ < 4)
					printf("## write of cluster %ld: %s\n", i, say(r));
			}
			fsync(fd);
		}
		close(fd);
	}
	printf("## holes and writes in %s: %ld writes, %ld failures\n", p, done, bad);
}

static void file(const char *p, const char *other, int sparse)
{
	build(p, other, sparse);
	chk(p, "as written");
	if (sparse) {
		holes(p);
		chk(p, "after holes and writes into them");
	}
	falloc(p, FALLOC_FL_COLLAPSE_RANGE, "collapse", 0, 320);
	chk(p, "after the collapse of the first 320 clusters");
	falloc(p, FALLOC_FL_COLLAPSE_RANGE, "collapse", 160, 16);
	chk(p, "after the collapse of 16 clusters");
	falloc(p, FALLOC_FL_INSERT_RANGE, "insert", 0, 16);
	chk(p, "after the insertion at the start");
	falloc(p, FALLOC_FL_INSERT_RANGE, "insert", 304, 16);
	chk(p, "after the insertion in the middle");
	printf("## truncate: %s\n", say(truncate(p, len / 2 + 100)));
	len = len / 2 + 100;
	chk(p, "after truncate");
}

int main(void)
{
	mkdir("/dev", 0755);
	mkdir("/m", 0755);
	mount("d", "/dev", "devtmpfs", 0, "");
	dup2(open("/dev/console", O_RDWR), 1);
	setvbuf(stdout, NULL, _IONBF, 0);
	want = malloc((long)(N + 64) * C);
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "sparse")));
	file("/m/n", "/m/g", 0);
	file("/m/sp", "/m/h", 1);
	sync();
	printf("## umount: %s\n", say(umount("/m")));
	printf("## end\n");
	reboot(RB_POWER_OFF);
	return 0;
}
