/* Open a[i] and b[i] at the same moment, from two threads, for every i. */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>

struct side {
	char **p;
	int *fd, n, flags;
	unsigned delay;		/* turns to wait, times i % 16 */
	atomic_int *me, *peer;
};

static void *
run(void *v)
{
	struct side *s = v;

	for (int i = 0; i < s->n; i++) {
		atomic_store(s->me, i + 1);
		while (atomic_load(s->peer) < i + 1)
			continue;
		for (volatile unsigned k = s->delay * (i % 16); k > 0; k--)
			continue;
		s->fd[i] = open(s->p[i], s->flags, 0644);
		if (s->fd[i] < 0)
			s->fd[i] = -errno;
	}
	return NULL;
}

int
race(char **a, char **b, int n, int flags, unsigned delay, int *fa, int *fb)
{
	atomic_int x = 0, y = 0;
	struct side s = { a, fa, n, flags, 0, &x, &y }, t = { b, fb, n, flags, delay, &y, &x };
	pthread_t p, q;

	if (pthread_create(&p, NULL, run, &s) || pthread_create(&q, NULL, run, &t))
		return -1;
	pthread_join(p, NULL);
	pthread_join(q, NULL);
	return 0;
}
