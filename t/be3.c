/* Symbolic links on a big-endian host. Runs as init with an NTFS volume on /dev/vda. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

static char longt[700];
static const char *const tg[] = { "sub", "sub/", "f", "C:data.txt", "C:/t/sub", "C:/t/f", longt, "missing", "../t/sub", "sub/in" };
#define NL ((int)(sizeof(tg) / sizeof(*tg)))

static const char *say(long r)
{
	return r < 0 ? strerror(errno) : "ok";
}

static int dtype(const char *name)
{
	struct dirent *e;
	DIR *d = opendir("/m/t");
	int t = -1;

	while (d && (e = readdir(d)))
		if (!strcmp(e->d_name, name))
			t = e->d_type;
	if (d)
		closedir(d);
	return t;
}

/* What readdir(), lstat(), readlink(), system.ntfs_attrib and stat() say about each link. */
static void show(const char *what, const char *pre)
{
	unsigned char a[4];
	char p[64], b[800];
	struct stat l, s;
	int i, t, n, x, r;

	printf("## %s\n", what);
	for (i = 0; i < NL; i++) {
		snprintf(p, sizeof(p), "%s%d", pre, i);
		t = dtype(p);
		snprintf(p, sizeof(p), "/m/t/%s%d", pre, i);
		memset(&l, 0, sizeof(l));
		r = lstat(p, &l);
		n = readlink(p, b, sizeof(b) - 1);
		b[n < 0 ? 0 : n] = 0;
		memset(a, 0xee, 4);
		x = lgetxattr(p, "system.ntfs_attrib", a, 4);
		printf("## %s%d: d_type %d, lstat %s mode %o size %ld, readlink %d \"%.40s\", ntfs_attrib %s %02x%02x%02x%02x (as stored), ",
		       pre, i, t, say(r), (unsigned int)l.st_mode, (long)l.st_size, n, b, say(x), a[0], a[1], a[2], a[3]);
		r = stat(p, &s);
		printf("stat %s%s\n", say(r), r ? "" : S_ISDIR(s.st_mode) ? ", a directory" : ", a file");
	}
}

static void again(const char *opt)
{
	printf("## umount: %s\n", say(umount("/m")));
	printf("## mount -o %s: %s\n", opt, say(mount("/dev/vda", "/m", "ntfs3", 0, opt)));
}

int main(void)
{
	char p[64], q[64];
	int i, fd;

	mkdir("/dev", 0755);
	mkdir("/m", 0755);
	mount("d", "/dev", "devtmpfs", 0, "");
	dup2(open("/dev/console", O_RDWR), 1);
	setvbuf(stdout, NULL, _IONBF, 0);
	for (i = 0; i < 300; i++)
		memcpy(longt + 2 * i, "./", 2);
	strcpy(longt + 600, "sub");
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "")));
	printf("## mkdir: %s %s %s\n", say(mkdir("/m/t", 0755)), say(mkdir("/m/t/sub", 0755)), say(mkdir("/m/t/sub/in", 0755)));
	fd = open("/m/t/f", O_CREAT | O_WRONLY, 0644);
	printf("## create f: %s\n", say(fd));
	close(fd);
	for (i = 0; i < NL; i++) {
		snprintf(p, sizeof(p), "/m/t/l%d", i);
		printf("## symlink l%d -> %.40s: %s\n", i, tg[i], say(symlink(tg[i], p)));
	}
	show("as made", "l");
	again("");
	show("after a new mount", "l");
	for (i = 0; i < NL; i++) {
		snprintf(p, sizeof(p), "/m/t/l%d", i);
		if (utimensat(AT_FDCWD, p, NULL, AT_SYMLINK_NOFOLLOW))
			printf("## utimensat l%d: %s\n", i, strerror(errno));
	}
	again("");
	show("after utimensat and a new mount", "l");
	for (i = 0; i < NL; i++) {
		snprintf(p, sizeof(p), "/m/t/l%d", i);
		snprintf(q, sizeof(q), "/m/t/r%d", i);
		if (rename(p, q))
			printf("## rename l%d: %s\n", i, strerror(errno));
	}
	again("");
	show("after a rename and a new mount", "r");
	again("native_symlink=rel");
	show("with native_symlink=rel", "r");
	printf("## umount: %s\n", say(umount("/m")));
	printf("## end\n");
	sync();
	reboot(RB_POWER_OFF);
	return 0;
}
