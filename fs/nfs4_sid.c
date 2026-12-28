// SPDX-License-Identifier: GPL-2.0-only
/*
 * Windows security identifiers in NFSv4 ACLs.
 *
 * A user or group from a Windows domain need not have a local id, and the id it
 * has can change.  An ACE can name it by its SID then.  Who has which SIDs is
 * known to the server that authenticated the user, which tells the kernel with
 * prctl(PR_SET_NFS4_SIDS) before it acts for the user.
 */

#include <linux/bsearch.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/mm.h>
#include <linux/nfs4_sid.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/user_namespace.h>

/* MS-DTYP 2.4.1: SECURITY_WORLD_SID_AUTHORITY, SECURITY_CREATOR_SID_AUTHORITY */
#define NFS4_SID_AUTHORITY_WORLD	1
#define NFS4_SID_AUTHORITY_CREATOR	3

static int nfs4_sid_cmp(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(struct nfs4_sid));
}

void nfs4_sid_list_free(struct nfs4_sid_list *list)
{
	kvfree(list);
}

/**
 * nfs4_set_sids - set the SIDs that this thread acts with, for prctl()
 * @uid: whose SIDs these are, in the caller's user namespace
 * @usids: the user's own SID and those of all its groups
 * @nr: number of them, 0 for no list
 * @flags: NFS4_SIDS_COMPLETE if none is missing
 *
 * The caller vouches for them as it does with setuid() and setgroups().  SIDs
 * have no user namespaces, so this takes the capabilities in the initial one.
 *
 * Return: 0 or a negative errno
 */
int nfs4_set_sids(uid_t uid, const struct nfs4_sid __user *usids,
		  unsigned long nr, unsigned long flags)
{
	struct nfs4_sid_list *list = NULL;
	struct cred *new;
	int error, i, j;

	if (!capable(CAP_SETUID) || !capable(CAP_SETGID))
		return -EPERM;
	if (nr > NFS4_SIDS_MAX || flags & ~NFS4_SIDS_COMPLETE || (!nr && flags))
		return -EINVAL;
	if (nr) {
		list = kvzalloc(struct_size(list, sids, nr), GFP_KERNEL_ACCOUNT);
		if (!list)
			return -ENOMEM;
		refcount_set(&list->usage, 1);
		list->nr = nr;
		list->complete = flags & NFS4_SIDS_COMPLETE;
		list->uid = make_kuid(current_user_ns(), uid);
		error = -EINVAL;
		if (!uid_valid(list->uid))
			goto fail;
		error = -EFAULT;
		if (copy_from_user(list->sids, usids, nr * sizeof(*usids)))
			goto fail;
		error = -EINVAL;
		for (i = 0; i < nr; i++) {
			const struct nfs4_sid *sid = &list->sids[i];

			if (sid->revision != 1 || !sid->num_sub ||
			    sid->num_sub > NFS4_SID_MAX_SUB)
				goto fail;
			for (j = sid->num_sub; j < NFS4_SID_MAX_SUB; j++)
				if (sid->sub[j])
					goto fail;
		}
		sort(list->sids, nr, sizeof(*list->sids), nfs4_sid_cmp, NULL);
	}
	error = -ENOMEM;
	new = prepare_creds();
	if (!new)
		goto fail;
	nfs4_sid_list_put(new->nfs4_sids);
	new->nfs4_sids = list;
	return commit_creds(new);
fail:
	kvfree(list);
	return error;
}

/**
 * nfs4_sid_match - whether the caller has a SID
 * @sid: the SID
 *
 * Does not sleep.  After a change of the fsuid the list is of somebody else,
 * and it is as if there was none.
 *
 * Return: NFS4_SID_YES, NFS4_SID_NO, or NFS4_SID_UNKNOWN if @sid is not in the
 * list and the list does not say that it is complete, or there is no list
 */
enum nfs4_sid_match nfs4_sid_match(const struct nfs4_sid *sid)
{
	const struct nfs4_sid_list *list = current_cred()->nfs4_sids;

	if (!list || !uid_eq(list->uid, current_fsuid()))
		return NFS4_SID_UNKNOWN;
	if (bsearch(sid, list->sids, list->nr, sizeof(*sid), nfs4_sid_cmp))
		return NFS4_SID_YES;
	return list->complete ? NFS4_SID_NO : NFS4_SID_UNKNOWN;
}

/* A decimal number after a "-", without a leading zero. */
static int nfs4_sid_number(const char **str, const char *end, u64 max, u64 *val)
{
	const char *p = *str;
	u64 n = 0;

	if (end - p < 2 || *p++ != '-' || !isdigit(*p))
		return -EINVAL;
	if (*p == '0' && end - p > 1 && isdigit(p[1]))
		return -EINVAL;
	/* @max is far below what overflows here. */
	for (; p < end && isdigit(*p); p++) {
		n = n * 10 + (*p - '0');
		if (n > max)
			return -EINVAL;
	}
	*val = n;
	*str = p;
	return 0;
}

/**
 * nfs4_sid_parse - make a SID from its text form
 * @sid: the result
 * @str: "S-1-", the authority and 1 to 15 sub-authorities, all decimal
 * @len: length of @str, which need not end in a NUL
 *
 * There is one way to write a SID, so that it is shown as it was set.
 *
 * Everyone, and the owner and group that a SID stands in for, are written as
 * the special who values of NFSv4.  No user has these in a list, so an ACE with
 * such a SID would not do what it says.
 *
 * Return: 0 or -EINVAL
 */
int nfs4_sid_parse(struct nfs4_sid *sid, const char *str, size_t len)
{
	const char *end = str + len;
	u64 val;

	memset(sid, 0, sizeof(*sid));
	if (len < 3 || memcmp(str, "S-1", 3))
		return -EINVAL;
	str += 3;
	if (nfs4_sid_number(&str, end, BIT_ULL(48) - 1, &val) ||
	    val == NFS4_SID_AUTHORITY_WORLD ||
	    val == NFS4_SID_AUTHORITY_CREATOR)
		return -EINVAL;
	sid->revision = 1;
	put_unaligned_be48(val, sid->authority);
	do {
		if (sid->num_sub == NFS4_SID_MAX_SUB ||
		    nfs4_sid_number(&str, end, U32_MAX, &val))
			return -EINVAL;
		sid->sub[sid->num_sub++] = cpu_to_le32(val);
	} while (str < end);
	return 0;
}

/**
 * nfs4_sid_print - write the text form of a SID
 * @sid: the SID
 * @buf: where to
 * @size: size of @buf, for which NFS4_SID_STRSIZE is always enough
 *
 * Return: the length without the NUL
 */
int nfs4_sid_print(const struct nfs4_sid *sid, char *buf, size_t size)
{
	int len, i;

	len = scnprintf(buf, size, "S-1-%llu",
			get_unaligned_be48(sid->authority));
	for (i = 0; i < sid->num_sub; i++)
		len += scnprintf(buf + len, size - len, "-%u",
				 le32_to_cpu(sid->sub[i]));
	return len;
}
