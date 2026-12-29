/*
 * Symbolic links with a short and a long target are made and removed on a
 * big-endian host; $Reparse is compared with the files afterwards, outside.
 * Runs as init with an NTFS volume on /dev/vda.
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

static char longt[700];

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
	printf("## branches taken (bit 1: resident tag read, bit 4: non-resident tag read): %s", b);
}

int main(void)
{
	struct stat st;
	char p[64], t[800];
	int i, n;

	mkdir("/dev", 0755);
	mkdir("/m", 0755);
	mkdir("/sys", 0755);
	mount("d", "/dev", "devtmpfs", 0, "");
	mount("s", "/sys", "sysfs", 0, "");
	dup2(open("/dev/console", O_RDWR), 1);
	setvbuf(stdout, NULL, _IONBF, 0);
	for (i = 0; i < 300; i++)
		memcpy(longt + 2 * i, "./", 2);
	strcpy(longt + 600, "sub");
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "")));
	printf("## mkdir: %s\n", say(mkdir("/m/t", 0755)));
	for (i = 0; i < 8; i++) {
		snprintf(p, sizeof(p), "/m/t/l%d", i);
		printf("## symlink l%d with a target of %d characters: %s\n", i, i & 1 ? 603 : 3,
		       say(symlink(i & 1 ? longt : "sub", p)));
	}
	sync();
	printf("## umount: %s\n", say(umount("/m")));
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "")));
	for (i = 0; i < 4; i++) {
		snprintf(p, sizeof(p), "/m/t/l%d", i);
		printf("## unlink l%d: %s\n", i, say(unlink(p)));
	}
	for (i = 0; i < 4; i++) {	/* links of ntfs-3g, with other tags */
		snprintf(p, sizeof(p), "/m/g%d", i);
		if (!lstat(p, &st))
			printf("## unlink g%d: %s\n", i, say(unlink(p)));
		snprintf(p, sizeof(p), "/m/j%d", i);
		if (!lstat(p, &st))
			printf("## rmdir j%d: %s\n", i, say(rmdir(p)));
	}
	sync();
	seen();
	for (i = 4; i < 8; i++) {
		snprintf(p, sizeof(p), "/m/t/l%d", i);
		n = readlink(p, t, sizeof(t) - 1);
		printf("## readlink l%d: %d characters, %s\n", i, n,
		       n > 0 && !strncmp(t, i & 1 ? longt : "sub", n) ? "right" : "WRONG");
	}
	printf("## umount: %s\n", say(umount("/m")));
	printf("## end\n");
	sync();
	reboot(RB_POWER_OFF);
	return 0;
}
