// SPDX-License-Identifier: GPL-2.0-only
/*
 * Denials of NFSv4 ACLs, on top of modes and POSIX ACLs.
 *
 * The mode and the POSIX ACL say what is allowed.  The list in the extended
 * attribute security.nfs4deny is looked at afterwards, and can only take away.
 *
 * The list has the order of an NFSv4 ACL (RFC 8881, section 6.2.1): for each
 * permission the first entry that names the caller decides.  An ALLOW does not
 * grant anything here; it only keeps later DENY entries from applying.
 *
 * chmod changes neither the list nor what it takes away.
 */
#define pr_fmt(fmt) "nfs4deny: " fmt

#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/lsm_hooks.h>
#include <linux/mnt_idmapping.h>
#include <linux/overflow.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/xattr.h>
#include <uapi/linux/lsm.h>
#include <uapi/linux/nfs4deny.h>

#define NFS4DENY_SUFFIX		"nfs4deny"
#define NFS4DENY_NAME		XATTR_SECURITY_PREFIX NFS4DENY_SUFFIX

#define NFS4DENY_RWX		(MAY_READ | MAY_WRITE | MAY_EXEC)
#define NFS4DENY_INHERIT	(NFS4DENY_FILE_INHERIT | NFS4DENY_DIR_INHERIT)
#define NFS4DENY_FLAGS		(NFS4DENY_INHERIT | NFS4DENY_INHERIT_ONLY)
#define NFS4DENY_MAX_SIZE	\
	(sizeof(struct nfs4deny_xattr) + \
	 NFS4DENY_MAX_ENTRIES * sizeof(struct nfs4deny_entry))

struct nfs4deny_ace {
	u8	type;
	u8	flags;
	u8	who;
	u8	perm;
	union {
		kuid_t	uid;
		kgid_t	gid;
	};
};

struct nfs4deny_list {
	struct rcu_head		rcu;
	refcount_t		ref;
	unsigned int		nr;
	struct nfs4deny_ace	aces[] __counted_by(nr);
};

/*
 * @list is NULL until the attribute was read.  @gen changes when the attribute
 * does, so that a value read before is not kept.
 */
struct nfs4deny_inode {
	spinlock_t			lock;	/* for gen and list */
	unsigned int			gen;
	struct nfs4deny_list __rcu	*list;
};

/* For inodes without the attribute; never freed. */
static struct nfs4deny_list nfs4deny_none;

static struct lsm_blob_sizes nfs4deny_blob_sizes __ro_after_init = {
	.lbs_inode = sizeof(struct nfs4deny_inode),
	.lbs_xattr_count = 1,
};

static struct nfs4deny_inode *nfs4deny_inode(const struct inode *inode)
{
	return inode->i_security + nfs4deny_blob_sizes.lbs_inode;
}

static struct nfs4deny_list *nfs4deny_alloc(unsigned int nr)
{
	struct nfs4deny_list *list;

	list = kzalloc(struct_size(list, aces, nr), GFP_NOFS);
	if (list) {
		refcount_set(&list->ref, 1);
		list->nr = nr;
	}
	return list;
}

static void nfs4deny_put(struct nfs4deny_list *list)
{
	if (list && list != &nfs4deny_none && refcount_dec_and_test(&list->ref))
		kfree_rcu(list, rcu);
}

/* What is cached, to be used outside of an RCU read section, or NULL. */
static struct nfs4deny_list *nfs4deny_get(const struct inode *inode)
{
	struct nfs4deny_inode *ni = nfs4deny_inode(inode);
	struct nfs4deny_list *list;

	rcu_read_lock();
	list = rcu_dereference(ni->list);
	if (list && list != &nfs4deny_none &&
	    !refcount_inc_not_zero(&list->ref))
		list = NULL;
	rcu_read_unlock();
	return list;
}

/* Replace what is cached; the attribute has changed, or the inode is new. */
static void nfs4deny_replace(struct inode *inode, struct nfs4deny_list *list)
{
	struct nfs4deny_inode *ni = nfs4deny_inode(inode);
	struct nfs4deny_list *old;

	spin_lock(&ni->lock);
	ni->gen++;
	old = rcu_replace_pointer(ni->list, list, lockdep_is_held(&ni->lock));
	spin_unlock(&ni->lock);
	nfs4deny_put(old);
}

static int nfs4deny_parse_entry(struct user_namespace *ns, bool dir,
				const struct nfs4deny_entry *e,
				struct nfs4deny_ace *ace)
{
	unsigned int type = le16_to_cpu(e->e_type);
	unsigned int flags = le16_to_cpu(e->e_flags);
	unsigned int who = le16_to_cpu(e->e_who);
	unsigned int perm = le16_to_cpu(e->e_perm);
	u32 id = le32_to_cpu(e->e_id);

	if (type > NFS4DENY_DENY || (flags & ~NFS4DENY_FLAGS) ||
	    who > NFS4DENY_NAMED_GROUP || !perm || (perm & ~NFS4DENY_RWX))
		return -EINVAL;
	if (flags && !dir)
		return -EINVAL;
	if ((flags & NFS4DENY_INHERIT_ONLY) && !(flags & NFS4DENY_INHERIT))
		return -EINVAL;

	ace->type = type;
	ace->flags = flags;
	ace->who = who;
	ace->perm = perm;
	switch (who) {
	case NFS4DENY_NAMED_USER:
		ace->uid = make_kuid(ns, id);
		return uid_valid(ace->uid) ? 0 : -EINVAL;
	case NFS4DENY_NAMED_GROUP:
		ace->gid = make_kgid(ns, id);
		return gid_valid(ace->gid) ? 0 : -EINVAL;
	default:
		return id ? -EINVAL : 0;
	}
}

static struct nfs4deny_list *nfs4deny_parse(const struct inode *inode,
					    const void *value, size_t size)
{
	const struct nfs4deny_xattr *x = value;
	struct nfs4deny_list *list;
	unsigned int i, nr;
	int error;

	if (size <= sizeof(*x) || size > NFS4DENY_MAX_SIZE ||
	    (size - sizeof(*x)) % sizeof(x->a_entries[0]) ||
	    le32_to_cpu(x->a_version) != NFS4DENY_VERSION)
		return ERR_PTR(-EINVAL);

	nr = (size - sizeof(*x)) / sizeof(x->a_entries[0]);
	list = nfs4deny_alloc(nr);
	if (!list)
		return ERR_PTR(-ENOMEM);
	for (i = 0; i < nr; i++) {
		error = nfs4deny_parse_entry(i_user_ns(inode),
					     S_ISDIR(inode->i_mode),
					     &x->a_entries[i], &list->aces[i]);
		if (error) {
			kfree(list);
			return ERR_PTR(error);
		}
	}
	return list;
}

static struct nfs4deny_list *nfs4deny_read(struct dentry *dentry,
					   struct inode *inode)
{
	struct nfs4deny_list *list;
	void *value;
	int size;

	size = __vfs_getxattr(dentry, inode, NFS4DENY_NAME, NULL, 0);
	if (size == -ENODATA || size == -EOPNOTSUPP)
		return &nfs4deny_none;
	if (size < 0)
		return ERR_PTR(size);
	if (size == 0 || size > NFS4DENY_MAX_SIZE)
		return ERR_PTR(-EINVAL);

	value = kmalloc(size, GFP_NOFS);
	if (!value)
		return ERR_PTR(-ENOMEM);
	size = __vfs_getxattr(dentry, inode, NFS4DENY_NAME, value, size);
	if (size == -ENODATA)
		list = &nfs4deny_none;
	else if (size < 0)
		list = ERR_PTR(size);
	else
		list = nfs4deny_parse(inode, value, size);
	kfree(value);
	return list;
}

/*
 * Read the attribute, and keep it unless it changed meanwhile.  -EAGAIN asks
 * the caller to look again.
 */
static int nfs4deny_load(struct inode *inode)
{
	struct nfs4deny_inode *ni = nfs4deny_inode(inode);
	struct nfs4deny_list *list;
	struct dentry *dentry;
	unsigned int gen;

	if (!(inode->i_opflags & IOP_XATTR)) {
		list = &nfs4deny_none;
		gen = READ_ONCE(ni->gen);
	} else {
		dentry = d_find_any_alias(inode);
		if (!dentry)
			return -ESTALE;
		spin_lock(&ni->lock);
		gen = ni->gen;
		spin_unlock(&ni->lock);
		list = nfs4deny_read(dentry, inode);
		dput(dentry);
		if (list == ERR_PTR(-ERANGE))
			return -EAGAIN;		/* it grew */
		if (IS_ERR(list))
			return PTR_ERR(list);
	}

	spin_lock(&ni->lock);
	if (ni->gen == gen && !rcu_access_pointer(ni->list)) {
		rcu_assign_pointer(ni->list, list);
		list = NULL;
	}
	spin_unlock(&ni->lock);
	nfs4deny_put(list);
	return -EAGAIN;
}

static bool nfs4deny_applies(const struct mnt_idmap *idmap,
			     const struct inode *inode,
			     const struct nfs4deny_ace *ace)
{
	struct user_namespace *ns = i_user_ns(inode);

	switch (ace->who) {
	case NFS4DENY_OWNER:
		return vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, inode),
				      current_fsuid());
	case NFS4DENY_GROUP:
		return vfsgid_in_group_p(i_gid_into_vfsgid(idmap, inode));
	case NFS4DENY_NAMED_USER:
		return vfsuid_eq_kuid(make_vfsuid(idmap, ns, ace->uid),
				      current_fsuid());
	case NFS4DENY_NAMED_GROUP:
		return vfsgid_in_group_p(make_vfsgid(idmap, ns, ace->gid));
	default:
		return true;
	}
}

/* The permissions out of @want that the list takes away. */
static int nfs4deny_denied(const struct mnt_idmap *idmap,
			   const struct inode *inode,
			   const struct nfs4deny_list *list, int want)
{
	const struct nfs4deny_ace *ace;
	int denied = 0;
	unsigned int i;

	for (i = 0; i < list->nr && want; i++) {
		ace = &list->aces[i];
		if ((ace->flags & NFS4DENY_INHERIT_ONLY) ||
		    !(ace->perm & want) ||
		    !nfs4deny_applies(idmap, inode, ace))
			continue;
		if (ace->type == NFS4DENY_DENY)
			denied |= ace->perm & want;
		want &= ~ace->perm;
	}
	return denied;
}

/* The privileges that override the mode, as in generic_permission(). */
static bool nfs4deny_capable(const struct mnt_idmap *idmap,
			     struct inode *inode, int denied)
{
	bool search = S_ISDIR(inode->i_mode) ? !(denied & MAY_WRITE) :
					       denied == MAY_READ;

	if (search &&
	    capable_wrt_inode_uidgid(idmap, inode, CAP_DAC_READ_SEARCH))
		return true;
	return capable_wrt_inode_uidgid(idmap, inode, CAP_DAC_OVERRIDE);
}

static int nfs4deny_inode_permission(const struct mnt_idmap *idmap,
				     struct inode *inode, int mask)
{
	struct nfs4deny_inode *ni = nfs4deny_inode(inode);
	const struct nfs4deny_list *list;
	int denied, error;

	if (!(mask & NFS4DENY_RWX))
		return 0;

	for (;;) {
		rcu_read_lock();
		list = rcu_dereference(ni->list);
		if (list)
			break;
		rcu_read_unlock();
		if (mask & MAY_NOT_BLOCK)
			return -ECHILD;
		error = nfs4deny_load(inode);
		if (error == -EAGAIN) {
			cond_resched();
			continue;
		}
		/* Not knowing the list is no reason to let anyone in. */
		pr_warn_ratelimited("cannot read the list of inode %llu on %s: %d\n",
				    (unsigned long long)inode->i_ino,
				    inode->i_sb->s_id, error);
		denied = mask & NFS4DENY_RWX;
		goto privileged;
	}
	denied = nfs4deny_denied(idmap, inode, list, mask & NFS4DENY_RWX);
	rcu_read_unlock();
	if (likely(!denied))
		return 0;
privileged:
	return nfs4deny_capable(idmap, inode, denied) ? 0 : -EACCES;
}

static bool nfs4deny_inherits(const struct nfs4deny_ace *ace, bool dir)
{
	/* A directory also hands on what is for files further down. */
	return ace->flags & (dir ? NFS4DENY_INHERIT : NFS4DENY_FILE_INHERIT);
}

static void nfs4deny_inherit_ace(struct nfs4deny_ace *ace, bool dir)
{
	if (!dir)
		ace->flags = 0;
	else if (ace->flags & NFS4DENY_DIR_INHERIT)
		ace->flags &= ~NFS4DENY_INHERIT_ONLY;
	else
		ace->flags |= NFS4DENY_INHERIT_ONLY;
}

/* The list for something new in a directory with @from; NULL if it has none. */
static struct nfs4deny_list *nfs4deny_inherit(const struct nfs4deny_list *from,
					      bool dir)
{
	struct nfs4deny_list *list;
	unsigned int i, nr = 0;

	for (i = 0; i < from->nr; i++)
		nr += nfs4deny_inherits(&from->aces[i], dir);
	if (!nr)
		return NULL;

	list = nfs4deny_alloc(nr);
	if (!list)
		return ERR_PTR(-ENOMEM);
	for (i = 0, nr = 0; i < from->nr; i++) {
		if (!nfs4deny_inherits(&from->aces[i], dir))
			continue;
		list->aces[nr] = from->aces[i];
		nfs4deny_inherit_ace(&list->aces[nr++], dir);
	}
	return list;
}

static struct nfs4deny_xattr *nfs4deny_to_xattr(struct user_namespace *ns,
						const struct nfs4deny_list *list,
						size_t *size)
{
	const struct nfs4deny_ace *ace;
	struct nfs4deny_xattr *x;
	struct nfs4deny_entry *e;
	unsigned int i;
	u32 id;

	*size = struct_size(x, a_entries, list->nr);
	x = kzalloc(*size, GFP_NOFS);
	if (!x)
		return NULL;
	x->a_version = cpu_to_le32(NFS4DENY_VERSION);
	for (i = 0; i < list->nr; i++) {
		ace = &list->aces[i];
		e = &x->a_entries[i];
		id = 0;
		if (ace->who == NFS4DENY_NAMED_USER)
			id = from_kuid(ns, ace->uid);
		else if (ace->who == NFS4DENY_NAMED_GROUP)
			id = from_kgid(ns, ace->gid);
		e->e_type = cpu_to_le16(ace->type);
		e->e_flags = cpu_to_le16(ace->flags);
		e->e_who = cpu_to_le16(ace->who);
		e->e_perm = cpu_to_le16(ace->perm);
		e->e_id = cpu_to_le32(id);
	}
	return x;
}

/*
 * The filesystem may be in the middle of a transaction, so nothing is read from
 * it here.  The check for the permission to write to @dir has read its list.
 * For O_TMPFILE @dir is not locked, and the list may have changed since.
 */
static int nfs4deny_inode_init_security(struct inode *inode, struct inode *dir,
					const struct qstr *qstr,
					struct xattr *xattrs, int *xattr_count)
{
	struct nfs4deny_list *from, *list;
	struct nfs4deny_xattr *value;
	struct xattr *xattr;
	size_t size;

	/* Nothing is allowed or denied through a link itself. */
	if (!dir || !xattrs || S_ISLNK(inode->i_mode))
		return -EOPNOTSUPP;

	from = nfs4deny_get(dir);
	if (!from)
		return -EAGAIN;
	list = nfs4deny_inherit(from, S_ISDIR(inode->i_mode));
	nfs4deny_put(from);
	if (IS_ERR(list))
		return PTR_ERR(list);
	if (!list)
		return -EOPNOTSUPP;

	value = nfs4deny_to_xattr(i_user_ns(inode), list, &size);
	/* What the filesystem stores is read back when it is needed. */
	kfree(list);
	if (!value)
		return -ENOMEM;
	xattr = lsm_get_xattr_slot(xattrs, xattr_count);
	xattr->name = NFS4DENY_SUFFIX;
	xattr->value = value;
	xattr->value_len = size;
	return 0;
}

/* Who may change the ACL may change the list; no privilege is needed. */
static int nfs4deny_inode_xattr_skipcap(const char *name)
{
	return !strcmp(name, NFS4DENY_NAME);
}

static int nfs4deny_inode_setxattr(const struct mnt_idmap *idmap,
				   struct dentry *dentry, const char *name,
				   const void *value, size_t size, int flags)
{
	struct inode *inode = d_backing_inode(dentry);
	struct nfs4deny_list *list;

	if (strcmp(name, NFS4DENY_NAME))
		return 0;
	if (!inode_owner_or_capable(idmap, inode))
		return -EPERM;
	if (S_ISLNK(inode->i_mode))
		return -EOPNOTSUPP;
	/* The value has the ids of the filesystem, and nobody translates them. */
	if (idmap != &nop_mnt_idmap || current_user_ns() != i_user_ns(inode))
		return -EOPNOTSUPP;

	list = nfs4deny_parse(inode, value, size);
	if (IS_ERR(list))
		return PTR_ERR(list);
	kfree(list);
	return 0;
}

static void nfs4deny_inode_post_setxattr(struct dentry *dentry,
					 const char *name, const void *value,
					 size_t size, int flags)
{
	if (!strcmp(name, NFS4DENY_NAME))
		nfs4deny_replace(d_backing_inode(dentry), NULL);
}

static int nfs4deny_inode_removexattr(const struct mnt_idmap *idmap,
				      struct dentry *dentry, const char *name)
{
	if (strcmp(name, NFS4DENY_NAME))
		return 0;
	return inode_owner_or_capable(idmap, d_backing_inode(dentry)) ?
	       0 : -EPERM;
}

static void nfs4deny_inode_post_removexattr(struct dentry *dentry,
					    const char *name)
{
	if (!strcmp(name, NFS4DENY_NAME))
		nfs4deny_replace(d_backing_inode(dentry), NULL);
}

static int nfs4deny_inode_alloc_security(struct inode *inode)
{
	struct nfs4deny_inode *ni = nfs4deny_inode(inode);

	spin_lock_init(&ni->lock);
	ni->gen = 0;
	RCU_INIT_POINTER(ni->list, NULL);
	return 0;
}

/* A path walk may look at the inode until the grace period is over. */
static void nfs4deny_inode_free_security_rcu(void *inode_security)
{
	struct nfs4deny_inode *ni;

	ni = inode_security + nfs4deny_blob_sizes.lbs_inode;
	nfs4deny_put(rcu_dereference_protected(ni->list, true));
}

static const struct lsm_id nfs4deny_lsmid = {
	.name = "nfs4deny",
	.id = LSM_ID_NFS4DENY,
};

static struct security_hook_list nfs4deny_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(inode_alloc_security, nfs4deny_inode_alloc_security),
	LSM_HOOK_INIT(inode_free_security_rcu, nfs4deny_inode_free_security_rcu),
	LSM_HOOK_INIT(inode_init_security, nfs4deny_inode_init_security),
	LSM_HOOK_INIT(inode_permission, nfs4deny_inode_permission),
	LSM_HOOK_INIT(inode_xattr_skipcap, nfs4deny_inode_xattr_skipcap),
	LSM_HOOK_INIT(inode_setxattr, nfs4deny_inode_setxattr),
	LSM_HOOK_INIT(inode_post_setxattr, nfs4deny_inode_post_setxattr),
	LSM_HOOK_INIT(inode_removexattr, nfs4deny_inode_removexattr),
	LSM_HOOK_INIT(inode_post_removexattr, nfs4deny_inode_post_removexattr),
};

static int __init nfs4deny_init(void)
{
	security_add_hooks(nfs4deny_hooks, ARRAY_SIZE(nfs4deny_hooks),
			   &nfs4deny_lsmid);
	return 0;
}

DEFINE_LSM(nfs4deny) = {
	.id = &nfs4deny_lsmid,
	.init = nfs4deny_init,
	.blobs = &nfs4deny_blob_sizes,
};
