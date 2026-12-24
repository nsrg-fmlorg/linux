/* Mounts each disk, does what its own label file says and powers off. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
	char dev[] = "/dev/vda", opt[] = "";
	struct stat st;
	int r, fd;
	long size;

	mkdir("/dev", 0755); mkdir("/m", 0755); mkdir("/proc", 0755);
	mount("d", "/dev", "devtmpfs", 0, 0);
	mount("p", "/proc", "proc", 0, 0);
	fd = open("/dev/console", O_RDWR);
	dup2(fd, 0); dup2(fd, 1); dup2(fd, 2);
	setvbuf(stdout, 0, _IONBF, 0);
	for (; dev[7] <= 'z' && !stat(dev, &st); dev[7]++) {
		char w[32] = "";

		r = mount(dev, "/m", "ntfs3", 0, opt);
		printf("## %s mount: %s\n", dev, r ? strerror(errno) : "ok");
		if (r)
			continue;
		fd = open("/m/size", O_RDONLY);
		if (fd >= 0) { read(fd, w, 31); close(fd); }
		size = -1; sscanf(w, "%ld", &size);
		r = stat("/m/f", &st);
		printf("f: %s, size %ld; truncate to %ld\n", r ? strerror(errno) : "ok", (long)st.st_size, size);
		if (size >= 0) {
			r = truncate("/m/f", size);
			printf("truncate: %s\n", r ? strerror(errno) : "ok");
		}
		r = stat("/m/f", &st);
		printf("f: %s, size %ld\n", r ? strerror(errno) : "ok", (long)st.st_size);
		sync();
		r = umount("/m");
		printf("umount: %s\n", r ? strerror(errno) : "ok");
	}
	printf("## end\n"); sync(); sleep(1);
	reboot(RB_POWER_OFF);
	return 0;
}
