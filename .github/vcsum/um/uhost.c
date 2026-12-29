/* 2026-12-30.  Start ./uml with a GRE vector device in legacy receive mode
 * (vec=0), and once its init says it is ready, send in one burst a GRE
 * frame whose protocol is not the one the device expects (0x6558), so
 * that gre_verify_header() fails, and four that it takes.  Run as root.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define FRAMES 5

static void send_gre(void)
{
	unsigned char p[4 + 64];
	struct sockaddr_in src = { .sin_family = AF_INET },
			   dst = { .sin_family = AF_INET };
	int s = socket(AF_INET, SOCK_RAW, 47), i;

	inet_pton(AF_INET, "127.0.0.2", &src.sin_addr);
	inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
	if (s < 0 || bind(s, (void *)&src, sizeof(src)) < 0) {
		perror("raw gre socket");
		return;
	}
	for (i = 0; i < FRAMES; i++) {
		memset(p, 0, sizeof(p));
		/* GRE without flags; IPv4 first, then Ethernet */
		p[2] = i ? 0x65 : 0x08;
		p[3] = i ? 0x58 : 0x00;
		memset(p + 4, 0xff, 6);		/* broadcast */
		p[4 + 6] = 0x02;
		p[4 + 12] = 0x88;		/* local experimental */
		p[4 + 13] = 0xb5;
		if (sendto(s, p, sizeof(p), 0, (void *)&dst, sizeof(dst)) < 0)
			perror("sendto");
	}
	printf("host: sent 1 GRE frame with protocol 0x0800 and %d with "
	       "0x6558, in one burst\n", FRAMES - 1);
	close(s);
}

int main(void)
{
	char line[2048];
	int pfd[2], sent = 0;
	FILE *f;
	pid_t pid;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (pipe(pfd) < 0)
		return 1;
	pid = fork();
	if (!pid) {
		dup2(pfd[1], 1); dup2(pfd[1], 2);
		close(pfd[0]);
		execl("./uml", "./uml", "mem=160M", "initrd=uinit.cpio",
		      "rdinit=/init",
		      "vec0:transport=gre,src=127.0.0.1,dst=127.0.0.2,vec=0",
		      "con=null", "con0=fd:0,fd:1", "TMPDIR=/dev/shm",
		      (char *)NULL);
		perror("exec ./uml");
		_exit(1);
	}
	close(pfd[1]);
	f = fdopen(pfd[0], "r");
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, "UML-") || strstr(line, "kmsg:") ||
		    strstr(line, "/sys/class") || strstr(line, "vec0") ||
		    strstr(line, "refcount") || strstr(line, "WARNING") ||
		    strstr(line, "Linux version") || strstr(line, "rror") ||
		    strstr(line, "anic"))
			printf("uml: %s", line);
		if (!sent && strstr(line, "UML-READY")) {
			sent = 1;
			sleep(1);
			send_gre();
		}
	}
	waitpid(pid, NULL, 0);
	printf("HOST-DONE\n");
	return 0;
}
