/* The names of streams on a big-endian host. Runs as init with an NTFS volume on /dev/vda. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *say(long r)
{
	return r < 0 ? strerror(errno) : "ok";
}

static void put(const char *p, const char *s)
{
	int fd = open(p, O_CREAT | O_WRONLY, 0644);
	long r = fd < 0 ? -1 : write(fd, s, strlen(s));

	printf("## create %s: %s\n", p, say(r));
	if (fd >= 0)
		close(fd);
}

static void get(const char *p)
{
	char b[100] = "";
	int fd = open(p, O_RDONLY);
	long r = fd < 0 ? -1 : read(fd, b, 99);

	printf("## read %s: %s \"%s\"\n", p, say(r), b);
	if (fd >= 0)
		close(fd);
}

static void look(void)
{
	static const char *const l[] = { "/m/f", "/m/f:s", "/m/f:t", "/m/g", "/m/h:t", "/m/h", "/m/\u3a00x", "/m/a\u3a00b" };
	struct dirent *e;
	DIR *d = opendir("/m");
	unsigned int i;

	printf("## names:");
	while (d && (e = readdir(d)))
		printf(" \"%s\"", e->d_name);
	printf("\n");
	if (d)
		closedir(d);
	for (i = 0; i < sizeof(l) / sizeof(*l); i++)
		get(l[i]);
}

static void chk(const char *what, int ok)
{
	printf("## %s %s\n", ok ? "PASS" : "FAIL", what);
}

/* Does @p read as @s?  NULL: it is not there. */
static int is(const char *p, const char *s)
{
	char b[100] = "";
	int fd = open(p, O_RDONLY);

	if (fd < 0)
		return !s && errno == ENOENT;
	if (read(fd, b, 99) < 0)
		b[0] = 0;
	close(fd);
	return s && !strcmp(b, s);
}

static unsigned int mode(const char *p)
{
	struct stat st;

	return stat(p, &st) ? 0 : st.st_mode & 07777;
}

struct fh {
	struct file_handle h;
	unsigned char b[MAX_HANDLE_SZ];
};

static int handle(const char *p, struct fh *f)
{
	int id;

	memset(f, 0, sizeof(*f));
	f->h.handle_bytes = MAX_HANDLE_SZ;
	return name_to_handle_at(AT_FDCWD, p, &f->h, &id, 0);
}

/* The same things that the other tests do on a little-endian host. */
static void steps(void)
{
	struct fh f, s;
	int fd, d = open("/m", O_RDONLY);

	errno = 0;
	chk("rename x y:s is refused", rename("/m/x", "/m/y:s") < 0 && errno == EINVAL && is("/m/x", "file x") && is("/m/y", NULL));
	errno = 0;
	chk("link x y:s is refused", link("/m/x", "/m/y:s") < 0 && errno == EINVAL && is("/m/y", NULL));
	errno = 0;
	chk("link p:s y is refused", link("/m/p:s", "/m/y") < 0 && errno == EOPNOTSUPP && is("/m/y", NULL));
	chk("p:s and q:s", is("/m/p:s", "s of p") && is("/m/q:s", "s of q"));
	chk("rename p q", !rename("/m/p", "/m/q") && is("/m/q:s", "s of p") && is("/m/p:s", NULL));
	chk("link q r", !link("/m/q", "/m/r") && is("/m/r:s", "s of p"));
	chk("chmod 600 r", !chmod("/m/r", 0600) && mode("/m/q:s") == 0600 && mode("/m/r:s") == 0600);
	chk("handles differ", !handle("/m/q", &f) && !handle("/m/r:s", &s) && memcmp(&f, &s, sizeof(f)));
	fd = open_by_handle_at(d, &f.h, O_RDONLY);
	chk("the handle of q", fd >= 0);
	if (fd >= 0)
		close(fd);
	fd = open_by_handle_at(d, &s.h, O_RDONLY);
	chk("the handle of r:s", fd < 0 && errno == ESTALE);
	if (fd >= 0)
		close(fd);
	fd = open("/m/q:s", O_RDONLY);
	chk("unlink r:s while it is open", !unlink("/m/r:s") && is("/m/q:s", NULL) && is("/m/r:s", NULL));
	put("/m/r:s", "new");
	chk("create it again", is("/m/q:s", "new") && is("/m/r:s", "new"));
	close(fd);
	close(d);
	chk("U+3A00 is no colon", is("/m/\u3a00x", "u3a00 first") && is("/m/a\u3a00b", "u3a00 inside"));
}

#define GETLABEL _IOR(0x94, 49, char[256])	/* FS_IOC_GETFSLABEL */
#define SETLABEL _IOW(0x94, 50, char[256])

static void nocase(void)
{
	char b[100] = "", l[256] = "a:b", r[100];
	struct stat x, y;
	int fd, n;

	put("/m/n", "file n");
	put("/m/n:\u00e9", "e acute");
	put("/m/n:\u00e8", "e grave");
	chk("two streams whose names differ beyond ASCII", is("/m/n:\u00e9", "e acute") && is("/m/n:\u00e8", "e grave"));
	chk("... have two inodes", !stat("/m/n:\u00e9", &x) && !stat("/m/n:\u00e8", &y) && is("/m/n:\u00e9", "e acute") && is("/m/n:\u00e8", "e grave"));
	put("/m/\u00c9", "a file");
	chk("the case of a file name", is("/m/\u00e9", "a file"));
	put("/m/x", "file x");
	unlink("/m/y"); unlink("/m/z");
	errno = 0;
	chk("rename x z:s with nocase", rename("/m/x", "/m/z:s") < 0 && errno == EINVAL && is("/m/x", "file x") && is("/m/z", NULL));
	chk("symlink", !symlink("C:/dir/f", "/m/sl"));
	fd = open("/m", O_RDONLY);
	chk("set the label a:b", !ioctl(fd, SETLABEL, l));
	ioctl(fd, GETLABEL, l);
	close(fd);
	umount("/m");
	printf("## mount again: %s\n", mount("/dev/vda", "/m", "ntfs3", 0, "ads,nocase,iocharset=utf8") ? strerror(errno) : "ok");
	n = readlink("/m/sl", b, 99);
	printf("## the link is \"%.*s\", the label was \"%s\"", n < 0 ? 0 : n, b, l);
	fd = open("/m", O_RDONLY);
	l[0] = 0;
	ioctl(fd, GETLABEL, l);
	close(fd);
	snprintf(r, sizeof(r), "%.*s", n < 0 ? 0 : n, b);
	printf(" and is \"%s\"\n", l);
	chk("the symlink after a new mount", strstr(r, "dir/f") != NULL);
	chk("the label after a new mount", !strcmp(l, "a:b"));
}

/* Streams of one file and names that differ in case only, where d_hash and d_compare fold the case. */
static void nocase2(const char *opt)
{
	int i;

	printf("## mount -o %s: %s\n", opt, say(mount("/dev/vda", "/m", "ntfs3", 0, opt)));
	mkdir("/m/nn", 0755);
	put("/m/nn/car", "base");
	put("/m/nn/car:p", "data p");
	put("/m/nn/car:q", "data q");
	put("/m/nn/\u00e9", "base 2");
	put("/m/nn/\u00e9:s", "data s");
	put("/m/nn/\u00e9:t", "data t");
	put("/m/nn/x\u3a00y", "3a00 y");
	put("/m/nn/x\u3a00z", "3a00 z");
	for (i = 0; i < 2; i++) {
		chk("car:p and car:q are two streams", is("/m/nn/car:p", "data p") && is("/m/nn/car:q", "data q"));
		chk("in the other order", is("/m/nn/car:q", "data q") && is("/m/nn/car:p", "data p"));
		chk("CAR:p and CAR:q", is("/m/nn/CAR:p", "data p") && is("/m/nn/CAR:q", "data q"));
		chk("streams of a name in the other case", is("/m/nn/\u00c9:s", "data s") && is("/m/nn/\u00c9:t", "data t"));
		get("/m/nn/\u00c9:s");
		get("/m/nn/\u00c9:t");
		get("/m/nn/\u00c9");
		get("/m/nn/\u00e9:s");
		get("/m/nn/\u00e9");
		chk("two names with U+3A00", is("/m/nn/x\u3a00y", "3a00 y") && is("/m/nn/x\u3a00z", "3a00 z"));
		chk("... in the other case", is("/m/nn/X\u3a00y", "3a00 y") && is("/m/nn/X\u3a00z", "3a00 z"));
		chk("no stream of that name", is("/m/nn/car:r", NULL) && is("/m/nn/CAR:r", NULL));
		printf("## umount: %s\n", say(umount("/m")));
		printf("## mount -o %s: %s\n", opt, say(mount("/dev/vda", "/m", "ntfs3", 0, opt)));
	}
	printf("## rmdir: %s %s %s\n", say(unlink("/m/nn/car")), say(unlink("/m/nn/\u00e9")), say(rmdir("/m/nn")));
	printf("## umount: %s\n", say(umount("/m")));
}

/* A symlink with a long target, changed and looked at through readdir() after a new mount. */
static void longlink(void)
{
	char t[201];
	struct dirent *e;
	struct stat st;
	int type = -1;
	DIR *d;

	memset(t, 'a', 200);
	t[200] = 0;
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "")));
	printf("## symlink of 200 bytes: %s\n", say(symlink(t, "/m/ll")));
	printf("## utimensat: %s\n", say(utimensat(AT_FDCWD, "/m/ll", NULL, AT_SYMLINK_NOFOLLOW)));
	printf("## umount: %s\n", say(umount("/m")));
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "")));
	d = opendir("/m");
	while (d && (e = readdir(d)))
		if (!strcmp(e->d_name, "ll"))
			type = e->d_type;
	if (d)
		closedir(d);
	printf("## d_type of the long symlink %d, lstat %s\n", type, lstat("/m/ll", &st) ? strerror(errno) : S_ISLNK(st.st_mode) ? "symlink" : "other");
	chk("readdir says DT_LNK for a long symlink after utimensat and a new mount", type == DT_LNK);
	printf("## unlink: %s, umount: %s\n", say(unlink("/m/ll")), say(umount("/m")));
}

int main(void)
{
	mkdir("/dev", 0755);
	mkdir("/m", 0755);
	mount("d", "/dev", "devtmpfs", 0, "");
	dup2(open("/dev/console", O_RDWR), 1);
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "ads,permissions,iocharset=utf8")));
	get("/m/old");
	get("/m/old:strm");
	put("/m/f", "file f");
	put("/m/f:s", "stream s");
	put("/m/f:t", "stream t");
	put("/m/g", "file g");
	put("/m/\u3a00x", "u3a00 first");
	put("/m/a\u3a00b", "u3a00 inside");
	put("/m/x", "file x");
	put("/m/p", "file p");
	put("/m/p:s", "s of p");
	put("/m/q", "file q");
	put("/m/q:s", "s of q");
	steps();
	printf("## rename g h:t: %s\n", say(rename("/m/g", "/m/h:t")));
	printf("## link f k:t: %s\n", say(link("/m/f", "/m/k:t")));
	printf("## mkdir k:u: %s\n", say(mkdir("/m/k:u", 0755)));
	look();
	printf("## umount: %s\n", say(umount("/m")));
	printf("## mount: %s\n", say(mount("/dev/vda", "/m", "ntfs3", 0, "ads,permissions,iocharset=utf8")));
	look();
	chk("after a new mount", is("/m/a\u3a00b", "u3a00 inside") && is("/m/\u3a00x", "u3a00 first") && is("/m/h", NULL) && is("/m/k", NULL) && is("/m/g", "file g") && is("/m/q", "file p"));
	umount("/m");
	printf("## mount nocase: %s\n", mount("/dev/vda", "/m", "ntfs3", 0, "ads,nocase,iocharset=utf8") ? strerror(errno) : "ok");
	nocase();
	printf("## umount: %s\n", say(umount("/m")));
	nocase2("ads,nocase,iocharset=utf8");
	nocase2("nocase,iocharset=utf8");
	longlink();
	printf("## end\n");
	reboot(RB_POWER_OFF);
	return 0;
}
