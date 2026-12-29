/*
 * Writes into the holes of a sparse file that ntfs-3g made with data in one
 * cluster of three, on a big-endian host.  Runs as init with the volume on
 * /dev/vda.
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

#define C 4096
#define N 4096

static unsigned char done[N];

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
		want = v % 3 == 1 ? v % 251 + 1 : done[v] ? 0xee : 0;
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

int main(void)
{
	static unsigned char b[C];
	long v, ok = 0, fail = 0;
	int fd;

	mkdir("/dev", 0755);
	mkdir("/m", 0755);
	mkdir("/sys", 0755);
	mount("d", "/dev", "devtmpfs", 0, "");
	mount("s", "/sys", "sysfs", 0, "");
	dup2(open("/dev/console", O_RDWR), 1);
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "")));
	chk("as ntfs-3g made it");
	memset(b, 0xee, C);
	fd = open("/m/f", O_RDWR);
	for (v = 0; v < N; v++) {
		if (v % 3 == 1)
			continue;
		if (pwrite(fd, b, C, v * C) == C) {
			done[v] = 1;
			ok++;
		} else if (fail++ < 4) {
			printf("## write of cluster %ld: %s\n", v, strerror(errno));
		}
		if (!(v & 63))
			fsync(fd);
	}
	printf("## fsync: %s\n", say(fsync(fd)));
	close(fd);
	printf("## writes into the holes: %ld ok, %ld failed\n", ok, fail);
	chk("after the writes");
	seen();
	printf("## umount: %s\n", say(umount("/m")));
	printf("## mount with force: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "force")));
	chk("after a new mount");
	sync();
	printf("## umount: %s\n", say(umount("/m")));
	printf("## end\n");
	reboot(RB_POWER_OFF);
	return 0;
}
