/* 2026-12-11.  /init inside UML (static, in UML's initramfs): bring vec0
 * up, wait for the frames the host side sends, print what the kernel
 * logged about them, power off.
 */
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

static void cat(const char *path)
{
	char b[256];
	int fd = open(path, O_RDONLY), n;

	if (fd < 0)
		return;
	n = read(fd, b, sizeof(b) - 1);
	if (n > 0) {
		b[n] = 0;
		printf("%s: %s", path, b);
	}
	close(fd);
}

int main(void)
{
	static char line[1024];
	struct utsname u;
	struct ifreq ifr;
	int s, k, n;

	mkdir("/proc", 0755); mkdir("/sys", 0755); mkdir("/dev", 0755);
	mount("proc", "/proc", "proc", 0, 0);
	mount("sysfs", "/sys", "sysfs", 0, 0);
	mount("devtmpfs", "/dev", "devtmpfs", 0, 0);
	setvbuf(stdout, NULL, _IONBF, 0);

	s = socket(AF_INET, SOCK_DGRAM, 0);
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "vec0");
	ifr.ifr_flags = IFF_UP | IFF_RUNNING;
	if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0)
		perror("vec0 up");
	uname(&u);
	printf("UML-READY %s\n", u.release);
	sleep(12);

	cat("/sys/class/net/vec0/statistics/rx_dropped");
	cat("/sys/class/net/vec0/statistics/rx_packets");
	k = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
	while ((n = read(k, line, sizeof(line) - 1)) > 0) {
		line[n] = 0;
		if (strstr(line, "vec0") || strstr(line, "header type") ||
		    strstr(line, "refcount_t") || strstr(line, "WARNING") ||
		    strstr(line, "Call Trace") || strstr(line, "kfree_skb") ||
		    strstr(line, "net_tx_action") || strstr(line, "vector_") ||
		    strstr(line, "BUG"))
			printf("kmsg: %s", strchr(line, ';') ? strchr(line, ';') + 1 : line);
	}
	printf("UML-DONE\n");
	sync();
	reboot(RB_POWER_OFF);
	return 0;
}
