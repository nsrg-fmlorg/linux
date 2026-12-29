/*
 * A sparse file that ntfs-3g made empty and ntfs3 wrote, on a volume whose
 * free space is single clusters, so that its segments begin inside a frame;
 * then a write into the hole right behind each such beginning, on a
 * big-endian host.  Runs as init with the volume on /dev/vda.
 * be6=1: write the file.  be6=2 b=<vcn>,<vcn>...: punch out the frames in
 * which the segments begin, and write there.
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
#define N	8192	/* clusters of the file */
#define FRAME	16
#define STEP	32
#define MAXB	32

static unsigned char state[N];	/* 0 as written, 1 punched out, 2 written again */

static const char *say(long r)
{
	return r < 0 ? strerror(errno) : "ok";
}

static void seen(void)
{
	char b[64] = "";
	int fd = open("/sys/module/ntfs3/parameters/test_seen", O_RDONLY);

	if (fd < 0) {
		printf("## branches taken: no hooks in this kernel\n");
		return;
	}
	read(fd, b, sizeof(b) - 1);
	close(fd);
	printf("## branches taken (bit 0: the frame starts in the segment before): %s", b);
}

static void chk(const char *what)
{
	static unsigned char b[C];
	int fd = open("/m/f", O_RDONLY);
	long v, i, bad = 0, unread = 0, first = -1;
	int want;

	for (v = 0; v < N; v++) {
		want = state[v] == 2 ? 0xee : state[v] == 1 ? 0 : v % STEP == 5 ? v % 251 + 1 : 0;
		if (pread(fd, b, C, v * C) != C) {
			unread++;
			continue;
		}
		for (i = 0; i < C; i++)
			if (b[i] != want)
				break;
		if (i < C) {
			if (first < 0)
				first = v;
			bad++;
		}
	}
	close(fd);
	printf("## %s: open %s; %ld of %d clusters wrong, first %ld; %ld not read\n", what, fd < 0 ? strerror(errno) : "ok", bad, N, first, unread);
}

static void first_boot(void)
{
	static unsigned char b[C];
	int fd[2], i, r = 0;
	long v, n = 0, ok = 0;

	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "")));
	/* Leave only single free clusters. */
	fd[0] = open("/m/keep", O_WRONLY | O_CREAT, 0644);
	fd[1] = open("/m/gone", O_WRONLY | O_CREAT, 0644);
	memset(b, 'k', C);
	while (r >= 0) {
		for (i = 0; i < 2 && r >= 0; i++) {
			r = write(fd[i], b, C) == C ? fsync(fd[i]) : -1;
			n++;
		}
	}
	close(fd[0]);
	close(fd[1]);
	printf("## the volume is full after %ld clusters; unlink of every other one: %s\n", n, say(unlink("/m/gone")));
	sync();
	fd[0] = open("/m/f", O_RDWR);
	printf("## open f: %s; truncate: %s\n", say(fd[0]), say(ftruncate(fd[0], (off_t)N * C)));
	for (v = 5; v < N; v += STEP) {
		memset(b, v % 251 + 1, C);
		if (pwrite(fd[0], b, C, v * C) == C && !fsync(fd[0]))
			ok++;
	}
	close(fd[0]);
	printf("## ntfs3 wrote %ld of %d clusters\n", ok, N / STEP);
	sync();
	chk("as ntfs3 wrote it");
	printf("## umount: %s\n", say(umount("/m")));
}

static void second_boot(const char *list)
{
	static unsigned char b[C];
	long bd[MAXB], v, f;
	int fd, i, k, nb = 0, ok = 0, fail = 0, res = 0;
	char *e;

	while (nb < MAXB && *list >= '0' && *list <= '9') {
		v = strtol(list, &e, 10);
		if (v > 0 && v < N)
			bd[nb++] = v;
		list = *e == ',' ? e + 1 : e;
	}
	printf("## mount with force: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "force")));
	fd = open("/m/f", O_RDWR);
	for (i = 0; i < nb; i++) {
		f = bd[i] / FRAME * FRAME;
		if (fallocate(fd, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, f * C, FRAME * C))
			res++;
		else
			for (k = 0; k < FRAME; k++)
				state[f + k] = 1;
	}
	close(fd);
	sync();
	printf("## the frames at the %d borders are punched out: %d failed\n", nb, res);
	printf("## umount: %s\n", say(umount("/m")));
	printf("## mount with force: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "force")));
	chk("before the writes");
	memset(b, 0xee, C);
	fd = open("/m/f", O_RDWR);
	for (i = 0; i < nb; i++) {
		v = bd[i];
		if (v % FRAME == 0)
			continue;
		if (pwrite(fd, b, C, v * C) == C) {
			state[v] = 2;
			ok++;
		} else {
			printf("## write of cluster %ld: %s\n", v, strerror(errno));
			fail++;
		}
		fsync(fd);
	}
	close(fd);
	sync();
	printf("## writes into the hole right behind the beginning of a segment: %d ok, %d failed\n", ok, fail);
	chk("after the writes");
	seen();
	printf("## umount: %s\n", say(umount("/m")));
	printf("## mount with force: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "force")));
	chk("after a new mount");
	sync();
	printf("## umount: %s\n", say(umount("/m")));
}

int main(void)
{
	static char cl[1024];
	char *p;
	int fd;

	mkdir("/dev", 0755);
	mkdir("/m", 0755);
	mkdir("/sys", 0755);
	mkdir("/proc", 0755);
	mount("d", "/dev", "devtmpfs", 0, "");
	mount("s", "/sys", "sysfs", 0, "");
	mount("p", "/proc", "proc", 0, "");
	dup2(open("/dev/console", O_RDWR), 1);
	setvbuf(stdout, NULL, _IONBF, 0);
	fd = open("/proc/cmdline", O_RDONLY);
	if (fd >= 0) {
		read(fd, cl, sizeof(cl) - 1);
		close(fd);
	}
	p = strstr(cl, " b=");
	if (strstr(cl, "be6=2") != NULL && p != NULL)
		second_boot(p + 3);
	else
		first_boot();
	printf("## end\n");
	reboot(RB_POWER_OFF);
	return 0;
}
