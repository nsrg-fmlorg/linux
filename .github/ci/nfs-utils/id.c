/* What does libnfsidmap make of a numeric owner? */
#include <stdio.h>
#include <sys/types.h>
#include <nfsidmap.h>

int
main(int argc, char **argv)
{
	uid_t uid;
	gid_t gid;
	int i, ru, rg;

	if (nfs4_init_name_mapping(NULL) != 0)
		printf("init failed\n");
	for (i = 1; i < argc; i++) {
		uid = gid = 12345;
		ru = nfs4_owner_to_uid(argv[i], &uid);
		rg = nfs4_group_owner_to_gid(argv[i], &gid);
		printf("%s: uid %u (%d) gid %u (%d)\n", argv[i], uid, ru, gid, rg);
	}
	return 0;
}
