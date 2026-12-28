/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Windows security identifiers in NFSv4 ACLs, and the ones that a process
 * acts with.
 */
#ifndef _LINUX_NFS4_SID_H
#define _LINUX_NFS4_SID_H

#include <linux/refcount.h>
#include <linux/types.h>
#include <linux/uidgid_types.h>
#include <uapi/linux/nfs4_sid.h>

/* "S-1-", the authority, and "-" with each sub-authority; a NUL */
#define NFS4_SID_STRSIZE	(4 + 15 + NFS4_SID_MAX_SUB * 11 + 1)

/**
 * struct nfs4_sid_list - the SIDs that a process acts with
 * @usage: references, one from each struct cred
 * @uid: whose SIDs these are.  With another fsuid the list does not count.
 * @complete: no SID of the user is missing
 * @nr: number of @sids
 * @sids: sorted by nfs4_sid_cmp()
 *
 * It never changes once it is in a struct cred.
 */
struct nfs4_sid_list {
	refcount_t	usage;
	kuid_t		uid;
	bool		complete;
	u32		nr;
	struct nfs4_sid	sids[] __counted_by(nr);
};

enum nfs4_sid_match {
	NFS4_SID_NO,
	NFS4_SID_YES,
	NFS4_SID_UNKNOWN,	/* nobody has told the kernel */
};

#ifdef CONFIG_FS_NFS4_SID
void nfs4_sid_list_free(struct nfs4_sid_list *list);

static inline void nfs4_sid_list_get(struct nfs4_sid_list *list)
{
	if (list)
		refcount_inc(&list->usage);
}

static inline void nfs4_sid_list_put(struct nfs4_sid_list *list)
{
	if (list && refcount_dec_and_test(&list->usage))
		nfs4_sid_list_free(list);
}

int nfs4_set_sids(uid_t uid, const struct nfs4_sid __user *usids,
		  unsigned long nr, unsigned long flags);
enum nfs4_sid_match nfs4_sid_match(const struct nfs4_sid *sid);
int nfs4_sid_parse(struct nfs4_sid *sid, const char *str, size_t len);
int nfs4_sid_print(const struct nfs4_sid *sid, char *buf, size_t size);
#else
static inline int nfs4_set_sids(uid_t uid, const struct nfs4_sid __user *usids,
				unsigned long nr, unsigned long flags)
{
	return -EINVAL;
}

static inline enum nfs4_sid_match nfs4_sid_match(const struct nfs4_sid *sid)
{
	return NFS4_SID_UNKNOWN;
}

static inline int nfs4_sid_parse(struct nfs4_sid *sid, const char *str,
				 size_t len)
{
	return -EINVAL;
}

static inline int nfs4_sid_print(const struct nfs4_sid *sid, char *buf,
				 size_t size)
{
	return 0;
}
#endif

#endif /* _LINUX_NFS4_SID_H */
