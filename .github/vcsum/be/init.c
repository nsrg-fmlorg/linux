/* 2026-12-23.  /init of the big-endian guest: mount what the tun
 * selftest needs, run it, power off. */
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
	char *argv[] = { "/tun", NULL };
	int st = -1;
	pid_t p;

	mkdir("/proc", 0755);
	mkdir("/sys", 0755);
	mkdir("/dev", 0755);
	mkdir("/tmp", 01777);
	mount("proc", "/proc", "proc", 0, NULL);
	mount("sysfs", "/sys", "sysfs", 0, NULL);
	mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	printf("BE-INIT: running /tun\n");
	fflush(stdout);
	p = fork();
	if (p == 0) {
		execv("/tun", argv);
		_exit(127);
	}
	waitpid(p, &st, 0);
	printf("BE-INIT: exit status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
	fflush(stdout);
	sync();
	reboot(RB_POWER_OFF);
	return 0;
}
