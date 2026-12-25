/*
 * Mounts each disk and does what its file "size" says, separated by ';':
 *   @<name>  use this file (f at first)
 *   t <size>, w <offset> <length>, p, c, i <offset> <length> (punch, collapse, insert)
 *   r        read the first 64 bytes
 *   h <offset> <hex>  write these bytes
 *   m        new mount
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/falloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>

static char buf[1 << 17];

static const char *say(long r)
{
	return r < 0 ? strerror(errno) : "ok";
}

static int mnt(const char *dev)
{
	int r = mount(dev, "/m", "ntfs3", 0, "ads");

	if (r)
		r = mount(dev, "/m", "ntfs3", 0, "");
	printf("## %s mount: %s\n", dev, say(r));
	return r;
}

static void look(const char *path)
{
	struct stat st;
	int r = stat(path, &st);

	if (r)
		printf("  %s: %s\n", path, say(r));
	else
		printf("  %s: size %ld, blocks %ld\n", path, (long)st.st_size, (long)st.st_blocks);
}

static int fall(const char *path, int mode, long a, long b)
{
	int r, fd = open(path, O_RDWR);

	if (fd < 0)
		return -1;
	r = fallocate(fd, mode, a, b);
	close(fd);
	return r;
}

static long put(const char *path, long off, long len)
{
	long r;
	int fd = open(path, O_RDWR);

	if (fd < 0)
		return -1;
	r = pwrite(fd, buf, len, off);
	if (r >= 0 && fsync(fd))
		r = -1;
	close(fd);
	return r;
}

static void one(char *op, char *path, const char *dev)
{
	long a = 0, b = 0, r = 0;
	char hex[200] = "";
	int i, fd;

	if (*op == '@') {
		snprintf(path, 80, "/m/%s", op + 1);
		look(path);
		return;
	}
	if (*op == 'h')
		sscanf(op + 1, "%ld %199s", &a, hex);
	else
		sscanf(op + 1, "%ld %ld", &a, &b);
	switch (*op) {
	case 't': r = truncate(path, a); break;
	case 'w': memset(buf, 0x5a, sizeof(buf)); r = put(path, a, b); break;
	case 'h':
		for (i = 0; hex[2 * i] && hex[2 * i + 1]; i++) {
			char x[3] = { hex[2 * i], hex[2 * i + 1], 0 };

			buf[i] = strtol(x, 0, 16);
		}
		r = put(path, a, i);
		break;
	case 'p': r = fall(path, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, a, b); break;
	case 'c': r = fall(path, FALLOC_FL_COLLAPSE_RANGE, a, b); break;
	case 'i': r = fall(path, FALLOC_FL_INSERT_RANGE, a, b); break;
	case 'm': umount("/m"); r = mnt(dev); break;
	case 'r':
		fd = open(path, O_RDONLY);
		r = fd < 0 ? -1 : read(fd, buf, 64);
		printf("  read %ld:", r);
		for (i = 0; i < r; i++)
			printf(" %02x", (unsigned char)buf[i]);
		printf("\n");
		close(fd);
		break;
	}
	printf("%s: %s\n", op, say(r));
	look(path);
}

int main(void)
{
	char dev[] = "/dev/vda";
	struct stat st;
	int fd;

	mkdir("/dev", 0755); mkdir("/m", 0755); mkdir("/proc", 0755);
	mount("d", "/dev", "devtmpfs", 0, 0);
	mount("p", "/proc", "proc", 0, 0);
	fd = open("/dev/console", O_RDWR);
	dup2(fd, 0); dup2(fd, 1); dup2(fd, 2);
	setvbuf(stdout, 0, _IONBF, 0);
	for (; dev[7] <= 'z' && !stat(dev, &st); dev[7]++) {
		char w[512] = "", path[80] = "/m/f", *p, *q;

		if (mnt(dev))
			continue;
		fd = open("/m/size", O_RDONLY);
		if (fd >= 0) {
			if (read(fd, w, sizeof(w) - 1) < 0)
				w[0] = 0;
			close(fd);
		}
		look(path);
		for (p = strtok_r(w, ";\n", &q); p; p = strtok_r(0, ";\n", &q))
			one(p, path, dev);
		sync();
		printf("umount: %s\n", say(umount("/m")));
	}
	printf("## end\n"); sync(); sleep(1);
	reboot(RB_POWER_OFF);
	return 0;
}
