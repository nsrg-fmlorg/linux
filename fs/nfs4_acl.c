// SPDX-License-Identifier: GPL-2.0-only
/*
 * NFSv4 ACLs (RFC 8881 section 6).
 *
 * vfs_get_nfs4_acl() and vfs_set_nfs4_acl_locked() give nfsd the ACLs of a
 * filesystem.  A filesystem can leave the rest to the VFS as well: the access
 * check, chmod, chown, the ACL of a new file and the xattr.  It sets
 * SB_I_NFS4ACL then and keeps the ACL in inode->i_nfs4_acl.
 *
 * chmod does not change such an ACL.  It marks it as limited by the mode, and
 * the ACL that counts is then made from both.  That one is used for the access
 * check and shown to whoever asks, so what is shown is what is enforced.
 *
 * An ACE can name a user or group by a Windows SID, with or without the local id
 * that this had when the ACE was made.  The SID counts for a caller whose SIDs
 * are known, and the id for others.  If there is none, an ACE that denies
 * something denies it to them too, since it could be meant for them.
 */

#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/export.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/fsnotify.h>
#include <linux/iversion.h>
#include <linux/mnt_idmapping.h>
#include <linux/nfs4_acl.h>
#include <linux/nfs4_sid.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/xattr.h>
#include <uapi/linux/nfs4.h>

#include "internal.h"

/**
 * sb_has_nfs4_acl - whether a filesystem has an NFSv4 ACL attribute
 * @sb: the superblock
 * @type: acl, dacl or sacl
 *
 * Return: true if nfsd can serve the attribute from this filesystem.
 */
bool sb_has_nfs4_acl(const struct super_block *sb, enum nfs4_acl_type type)
{
	return sb->s_nfs4_acl_op && sb->s_nfs4_acl_op->supports(sb, type);
}
EXPORT_SYMBOL_GPL(sb_has_nfs4_acl);

/**
 * sb_nfs4_aclsupport - the ACE types that a filesystem takes
 * @sb: the superblock
 *
 * Return: ACL4_SUPPORT_* flags; 0 for a filesystem without NFSv4 ACLs.
 */
u32 sb_nfs4_aclsupport(const struct super_block *sb)
{
	return sb->s_nfs4_acl_op ? sb->s_nfs4_acl_op->aclsupport(sb) : 0;
}
EXPORT_SYMBOL_GPL(sb_nfs4_aclsupport);

/* LSMs know an ACL by the xattr that shows it to user space. */
static const char *nfs4_acl_xattr_name(enum nfs4_acl_type type)
{
	switch (type) {
	case NFS4ACL_DACL:
		return XATTR_NAME_NFSV4_DACL;
	case NFS4ACL_SACL:
		return XATTR_NAME_NFSV4_SACL;
	default:
		return XATTR_NAME_NFSV4_ACL;
	}
}

/**
 * vfs_get_nfs4_acl - get an NFSv4 ACL
 * @dentry: the object
 * @type: acl, dacl or sacl
 *
 * As with vfs_get_acl(), the ids are the filesystem's, and a caller on an
 * idmapped mount maps them with make_vfsuid() and make_vfsgid().
 *
 * Return: the ACL, which the caller must kvfree(), or an ERR_PTR.
 */
struct nfs4_acl *vfs_get_nfs4_acl(struct dentry *dentry,
				  enum nfs4_acl_type type)
{
	struct inode *inode = d_inode(dentry);
	int error;

	if (is_bad_inode(inode))
		return ERR_PTR(-EIO);
	if (!sb_has_nfs4_acl(inode->i_sb, type))
		return ERR_PTR(-EOPNOTSUPP);
	error = security_inode_getxattr(dentry, nfs4_acl_xattr_name(type));
	if (error)
		return ERR_PTR(error);
	return inode->i_sb->s_nfs4_acl_op->get_acl(dentry, type);
}
EXPORT_SYMBOL_GPL(vfs_get_nfs4_acl);

/*
 * Translate the ids of @acl from the mount's idmapping into the filesystem's,
 * as vfs_set_acl_idmapped_mnt() does for POSIX ACLs.  An id that the
 * filesystem cannot store is -EOVERFLOW, as in notify_change().
 */
static int nfs4_acl_from_mnt(const struct mnt_idmap *idmap,
			     struct user_namespace *fs_userns,
			     struct nfs4_acl *acl)
{
	struct nfs4_ace *ace;

	for (ace = acl->aces; ace < acl->aces + acl->naces; ace++) {
		if (ace->whotype != NFS4_ACL_WHO_NAMED)
			continue;
		if (ace->flag & NFS4_ACE_IDENTIFIER_GROUP) {
			ace->who_gid = from_vfsgid(idmap, fs_userns,
						   VFSGIDT_INIT(ace->who_gid));
			if (!kgid_has_mapping(fs_userns, ace->who_gid))
				return -EOVERFLOW;
		} else {
			ace->who_uid = from_vfsuid(idmap, fs_userns,
						   VFSUIDT_INIT(ace->who_uid));
			if (!kuid_has_mapping(fs_userns, ace->who_uid))
				return -EOVERFLOW;
		}
	}
	return 0;
}

/**
 * vfs_set_nfs4_acl_locked - set an NFSv4 ACL
 * @idmap: idmap of the mount
 * @dentry: the object, with its inode locked
 * @type: acl, dacl or sacl
 * @acl: the ACL, whose ids are translated in place into the filesystem's
 *
 * Who may set the ACL is the filesystem's decision, since an NFSv4 ACL can
 * grant that to others than the owner.
 *
 * Return: 0 or a negative errno: -EAGAIN while a delegation is recalled,
 * -EOVERFLOW if the filesystem cannot represent a user or group in the ACL.
 */
int vfs_set_nfs4_acl_locked(const struct mnt_idmap *idmap,
			    struct dentry *dentry, enum nfs4_acl_type type,
			    struct nfs4_acl *acl)
{
	const char *name = nfs4_acl_xattr_name(type);
	struct inode *inode = d_inode(dentry);
	int error;

	if (is_bad_inode(inode))
		return -EIO;
	if (!sb_has_nfs4_acl(inode->i_sb, type))
		return -EOPNOTSUPP;
	error = may_write_xattr(idmap, inode);
	if (error)
		return error;
	error = security_inode_setxattr(idmap, dentry, name, NULL, 0, 0);
	if (error)
		return error;
	/* Before the ids change, so that the caller can try again. */
	error = try_break_deleg(inode, 0, NULL);
	if (error)
		return error;
	error = nfs4_acl_from_mnt(idmap, i_user_ns(inode), acl);
	if (error)
		return error;
	error = inode->i_sb->s_nfs4_acl_op->set_acl(dentry, type, acl);
	if (error)
		return error;
	fsnotify_xattr(dentry);
	security_inode_post_setxattr(dentry, name, NULL, 0, 0);
	return 0;
}
EXPORT_SYMBOL_GPL(vfs_set_nfs4_acl_locked);

/* The SIDs of an ACL.  sid in struct nfs4_ace is an index from 1, 0 for none. */
struct nfs4_acl_sids {
	u32		nr;
	struct nfs4_sid	sid[] __counted_by(nr);
};

/*
 * An ACL that the VFS evaluates.  It never changes once it is in an inode, but
 * is replaced under the inode lock.
 */
struct nfs4_inode_acl {
	refcount_t	ref;
	struct rcu_head	rcu;
	struct nfs4_acl	*stored;	/* as it was set */
	struct nfs4_acl	*acl;		/* what counts; @stored if not limited */
	struct nfs4_acl_sids *sids;	/* of both, or NULL */
	bool		limited;	/* the mode limits @stored */
};

#define NFS4_ACE_INHERIT_FLAGS	(NFS4_ACE_FILE_INHERIT_ACE | \
				 NFS4_ACE_DIRECTORY_INHERIT_ACE | \
				 NFS4_ACE_NO_PROPAGATE_INHERIT_ACE | \
				 NFS4_ACE_INHERIT_ONLY_ACE)
#define NFS4_ACE_WRITE_FILE	(NFS4_ACE_WRITE_DATA | NFS4_ACE_APPEND_DATA)
/* What everybody gets besides the mode, and the owner on top of that. */
#define NFS4_ACE_EVERYONE_BASE	(NFS4_ACE_READ_ACL | \
				 NFS4_ACE_READ_ATTRIBUTES | \
				 NFS4_ACE_READ_NAMED_ATTRS | \
				 NFS4_ACE_SYNCHRONIZE)
#define NFS4_ACE_OWNER_BASE	(NFS4_ACE_EVERYONE_BASE | \
				 NFS4_ACE_WRITE_ACL | \
				 NFS4_ACE_WRITE_OWNER | \
				 NFS4_ACE_WRITE_ATTRIBUTES | \
				 NFS4_ACE_WRITE_NAMED_ATTRS)
#define NFS4_ACE_KNOWN_FLAGS	(NFS4_ACE_INHERIT_FLAGS | \
				 NFS4_ACE_IDENTIFIER_GROUP | \
				 NFS4_ACE_INHERITED_ACE)

/* RFC 8881 section 6.3.2: write on a directory includes DELETE_CHILD. */
static u32 nfs4_mask_from_perm(unsigned int perm, bool isdir)
{
	u32 mask = 0;

	if (perm & MAY_READ)
		mask |= NFS4_ACE_READ_DATA;
	if (perm & MAY_WRITE)
		mask |= NFS4_ACE_WRITE_FILE;
	if (perm & MAY_WRITE && isdir)
		mask |= NFS4_ACE_DELETE_CHILD;
	if (perm & MAY_EXEC)
		mask |= NFS4_ACE_EXECUTE;
	return mask;
}

/*
 * Whether @ace names this very user or group, and not OWNER@ or GROUP@.  With a
 * SID it cannot be told: the id may be somebody else's by now.
 */
static bool nfs4_ace_names_uid(const struct nfs4_ace *ace, kuid_t uid)
{
	return ace->whotype == NFS4_ACL_WHO_NAMED && !ace->sid &&
	       !(ace->flag & NFS4_ACE_IDENTIFIER_GROUP) &&
	       uid_eq(ace->who_uid, uid);
}

static bool nfs4_ace_names_gid(const struct nfs4_ace *ace, kgid_t gid)
{
	return ace->whotype == NFS4_ACL_WHO_NAMED && !ace->sid &&
	       ace->flag & NFS4_ACE_IDENTIFIER_GROUP &&
	       gid_eq(ace->who_gid, gid);
}

static void nfs4_acl_add(struct nfs4_acl *acl, u32 type, int whotype, u32 mask)
{
	if (type == NFS4_ACE_ACCESS_DENIED_ACE_TYPE && !mask)
		return;
	acl->aces[acl->naces++] = (struct nfs4_ace) {
		.type		= type,
		.flag		= whotype == NFS4_ACL_WHO_GROUP ?
				  NFS4_ACE_IDENTIFIER_GROUP : 0,
		.access_mask	= mask,
		.whotype	= whotype,
	};
}

/* At most this many ACEs come out of nfs4_acl_limit() for @naces. */
static size_t nfs4_acl_limit_max(size_t naces)
{
	return 3 * naces + 6;
}

/*
 * Make the ACL that counts, @new, from the stored one, @acl, and the mode.
 *
 * The owner, the owning group and everyone else get what the mode says.  An
 * ACE that allows something to another user or group allows what the group
 * permissions of the mode have too.  One that denies something is kept.  An
 * ACE that names the owner or the owning group says nothing while they are.
 *
 * If it has a SID as well, it can be meant for somebody else, and is kept.  The
 * owner gets what the mode says before one that denies it.  The members of the
 * owning group do not, as that would pass over an ACE that denies it to one of
 * them.
 */
static void nfs4_acl_limit(struct nfs4_acl *new, const struct nfs4_acl *acl,
			   umode_t mode, kuid_t uid, kgid_t gid)
{
	const bool isdir = S_ISDIR(mode);
	const unsigned int o = mode >> 6 & 7, g = mode >> 3 & 7, e = mode & 7;
	const u32 owner = NFS4_ACE_OWNER_BASE | nfs4_mask_from_perm(o, isdir);
	const u32 group = NFS4_ACE_EVERYONE_BASE | nfs4_mask_from_perm(g, isdir);
	const struct nfs4_ace *ace, *end = acl->aces + acl->naces;

	new->flag = acl->flag;
	new->naces = 0;

	/* A group below can have the owner in it. */
	nfs4_acl_add(new, NFS4_ACE_ACCESS_DENIED_ACE_TYPE, NFS4_ACL_WHO_OWNER,
		     nfs4_mask_from_perm((g | e) & ~o, isdir));

	for (ace = acl->aces; ace < end; ace++) {
		const bool allow = ace->type == NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE;
		const bool named = (ace->whotype == NFS4_ACL_WHO_NAMED ||
				    ace->whotype == NFS4_ACL_WHO_SID) &&
				   !nfs4_ace_names_uid(ace, uid) &&
				   !nfs4_ace_names_gid(ace, gid);
		struct nfs4_ace *n;

		if (allow && named && ace->access_mask & group &&
		    !(ace->flag & NFS4_ACE_INHERIT_ONLY_ACE)) {
			n = &new->aces[new->naces++];
			*n = *ace;
			n->access_mask &= group;
			n->flag &= ~NFS4_ACE_INHERIT_FLAGS;
		}
		if (allow || !named) {
			/* Only what it passes on to new files is left. */
			if (!(ace->flag & (NFS4_ACE_FILE_INHERIT_ACE |
					   NFS4_ACE_DIRECTORY_INHERIT_ACE)))
				continue;
			n = &new->aces[new->naces++];
			*n = *ace;
			n->flag |= NFS4_ACE_INHERIT_ONLY_ACE;
		} else {
			if (ace->sid && ace->whotype == NFS4_ACL_WHO_NAMED &&
			    !(ace->flag & (NFS4_ACE_IDENTIFIER_GROUP |
					   NFS4_ACE_INHERIT_ONLY_ACE)) &&
			    uid_eq(ace->who_uid, uid) &&
			    ace->access_mask & owner)
				nfs4_acl_add(new, NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE,
					     NFS4_ACL_WHO_OWNER,
					     ace->access_mask & owner);
			new->aces[new->naces++] = *ace;
		}
	}

	/* The owner can be in the group that is about to be denied. */
	if (o & e & ~g)
		nfs4_acl_add(new, NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE,
			     NFS4_ACL_WHO_OWNER,
			     nfs4_mask_from_perm(o & e & ~g, isdir));
	nfs4_acl_add(new, NFS4_ACE_ACCESS_DENIED_ACE_TYPE, NFS4_ACL_WHO_GROUP,
		     nfs4_mask_from_perm(e & ~g, isdir));

	/*
	 * An ACE that denies the owner something by name goes behind OWNER@,
	 * where it does nothing.  It counts again after a chown, even if the
	 * ACL has been read and written back meanwhile.
	 */
	nfs4_acl_add(new, NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE, NFS4_ACL_WHO_OWNER,
		     owner);
	for (ace = acl->aces; ace < end; ace++)
		if (ace->type == NFS4_ACE_ACCESS_DENIED_ACE_TYPE &&
		    !(ace->flag & NFS4_ACE_INHERIT_ONLY_ACE) &&
		    nfs4_ace_names_uid(ace, uid)) {
			new->aces[new->naces] = *ace;
			new->aces[new->naces++].flag &= ~NFS4_ACE_INHERIT_FLAGS;
		}
	nfs4_acl_add(new, NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE, NFS4_ACL_WHO_GROUP,
		     group);
	for (ace = acl->aces; ace < end; ace++)
		if (ace->type == NFS4_ACE_ACCESS_DENIED_ACE_TYPE &&
		    !(ace->flag & NFS4_ACE_INHERIT_ONLY_ACE) &&
		    nfs4_ace_names_gid(ace, gid)) {
			new->aces[new->naces] = *ace;
			new->aces[new->naces++].flag &= ~NFS4_ACE_INHERIT_FLAGS;
		}
	nfs4_acl_add(new, NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE,
		     NFS4_ACL_WHO_EVERYONE,
		     NFS4_ACE_EVERYONE_BASE | nfs4_mask_from_perm(e, isdir));
}

static struct nfs4_inode_acl *
nfs4_inode_acl_alloc(const struct nfs4_acl *acl,
		     const struct nfs4_acl_sids *sids, bool limited)
{
	size_t max = limited ? nfs4_acl_limit_max(acl->naces) : 0;
	struct nfs4_inode_acl *ia;
	size_t size;
	void *end;

	size = size_add(sizeof(*ia), struct_size(acl, aces, acl->naces));
	if (limited)
		size = size_add(size, struct_size(acl, aces, max));
	if (sids)
		size = size_add(size, struct_size(sids, sid, sids->nr));
	ia = kvzalloc(size, GFP_KERNEL_ACCOUNT);
	if (!ia)
		return NULL;
	refcount_set(&ia->ref, 1);
	ia->limited = limited;
	ia->stored = (struct nfs4_acl *)(ia + 1);
	memcpy(ia->stored, acl, struct_size(acl, aces, acl->naces));
	end = &ia->stored->aces[acl->naces];
	ia->acl = ia->stored;
	if (limited) {
		ia->acl = end;
		end = &ia->acl->aces[max];
	}
	if (sids) {
		ia->sids = end;
		ia->sids->nr = sids->nr;
		memcpy(ia->sids->sid, sids->sid,
		       flex_array_size(sids, sid, sids->nr));
	}
	return ia;
}

static void nfs4_inode_acl_put(struct nfs4_inode_acl *ia)
{
	if (ia && refcount_dec_and_test(&ia->ref))
		kvfree_rcu(ia, rcu);
}

static struct nfs4_inode_acl *nfs4_inode_acl_get(struct inode *inode)
{
	struct nfs4_inode_acl *ia;

	rcu_read_lock();
	do {
		ia = rcu_dereference(inode->i_nfs4_acl);
	} while (ia && !refcount_inc_not_zero(&ia->ref));
	rcu_read_unlock();
	return ia;
}

/* The inode is locked, or nobody else has seen it yet. */
static void nfs4_inode_acl_replace(struct inode *inode,
				   struct nfs4_inode_acl *ia)
{
	nfs4_inode_acl_put(rcu_replace_pointer(inode->i_nfs4_acl, ia, true));
}

void nfs4_inode_acl_free(struct inode *inode)
{
	nfs4_inode_acl_replace(inode, NULL);
}

static bool nfs4_ace_names_caller(const struct mnt_idmap *idmap,
				  struct user_namespace *fs_userns,
				  const struct nfs4_ace *ace,
				  const struct nfs4_acl_sids *sids)
{
	vfsuid_t vfsuid;

	if (ace->sid) {
		switch (nfs4_sid_match(&sids->sid[ace->sid - 1])) {
		case NFS4_SID_YES:
			return true;
		case NFS4_SID_NO:
			return false;
		case NFS4_SID_UNKNOWN:
			break;
		}
		if (ace->whotype == NFS4_ACL_WHO_SID)
			return ace->type == NFS4_ACE_ACCESS_DENIED_ACE_TYPE;
	}

	if (ace->flag & NFS4_ACE_IDENTIFIER_GROUP)
		return vfsgid_in_group_p(make_vfsgid(idmap, fs_userns,
						     ace->who_gid));
	vfsuid = make_vfsuid(idmap, fs_userns, ace->who_uid);
	return vfsuid_eq_kuid(vfsuid, current_fsuid());
}

/*
 * Whether the caller gets all of @want and is not denied any of @nodeny.  The
 * first ACE for the caller that mentions a permission decides on it.
 */
static int nfs4_acl_check(const struct mnt_idmap *idmap, struct inode *inode,
			  const struct nfs4_inode_acl *ia, u32 want, u32 nodeny)
{
	const struct nfs4_acl *acl = ia->acl;
	const struct nfs4_ace *ace;
	u32 allowed = 0;

	for (ace = acl->aces; ace < acl->aces + acl->naces; ace++) {
		bool match;

		if (ace->flag & NFS4_ACE_INHERIT_ONLY_ACE)
			continue;
		if (!(ace->access_mask & (want | nodeny) & ~allowed))
			continue;
		switch (ace->whotype) {
		case NFS4_ACL_WHO_OWNER:
			match = vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, inode),
					       current_fsuid());
			break;
		case NFS4_ACL_WHO_GROUP:
			match = vfsgid_in_group_p(i_gid_into_vfsgid(idmap,
								    inode));
			break;
		case NFS4_ACL_WHO_EVERYONE:
			match = true;
			break;
		case NFS4_ACL_WHO_NAMED:
		case NFS4_ACL_WHO_SID:
			match = nfs4_ace_names_caller(idmap, i_user_ns(inode),
						      ace, ia->sids);
			break;
		default:
			/* nfs4_acl_valid() lets no other in. */
			return -EACCES;
		}
		if (!match)
			continue;
		if (ace->type != NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE)
			return -EACCES;
		allowed |= ace->access_mask;
		if (!((want | nodeny) & ~allowed))
			return 0;
	}
	return want & ~allowed ? -EACCES : 0;
}

/**
 * nfs4_acl_permission - check access by the NFSv4 ACL of an inode
 * @idmap: idmap of the mount
 * @inode: the inode
 * @mask: MAY_* bits
 *
 * Does not sleep.  The VFS asks for write on a directory to create a file, to
 * create a directory and to remove something, and does not say which.  So the
 * caller needs ADD_FILE and ADD_SUBDIRECTORY and must not be denied
 * DELETE_CHILD.
 *
 * Return: 0, -EACCES, or -EAGAIN if there is no ACL and the mode decides.
 */
int nfs4_acl_permission(const struct mnt_idmap *idmap, struct inode *inode,
			int mask)
{
	const struct nfs4_inode_acl *ia;
	u32 want = nfs4_mask_from_perm(mask, false);
	u32 nodeny = 0;
	int error = -EAGAIN;

	if (mask & MAY_WRITE && S_ISDIR(inode->i_mode))
		nodeny = NFS4_ACE_DELETE_CHILD;
	rcu_read_lock();
	ia = rcu_dereference(inode->i_nfs4_acl);
	if (ia)
		error = nfs4_acl_check(idmap, inode, ia, want, nodeny);
	rcu_read_unlock();
	return error;
}

/* RFC 8881 section 6.3.2.1.  ACEs of named users and groups do not count. */
static umode_t nfs4_acl_to_mode(const struct nfs4_acl *acl, bool isdir)
{
	static const int whotypes[] = {
		NFS4_ACL_WHO_EVERYONE, NFS4_ACL_WHO_GROUP, NFS4_ACL_WHO_OWNER,
	};
	const struct nfs4_ace *ace;
	umode_t mode = 0;
	int i, perm;

	for (i = 0; i < ARRAY_SIZE(whotypes); i++) {
		u32 allowed = 0, denied = 0;

		for (ace = acl->aces; ace < acl->aces + acl->naces; ace++) {
			if (ace->flag & NFS4_ACE_INHERIT_ONLY_ACE)
				continue;
			if (ace->whotype != whotypes[i] &&
			    ace->whotype != NFS4_ACL_WHO_EVERYONE)
				continue;
			if (ace->type == NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE)
				allowed |= ace->access_mask & ~denied;
			else
				denied |= ace->access_mask & ~allowed;
		}
		for (perm = 1; perm < 8; perm <<= 1) {
			u32 mask = nfs4_mask_from_perm(perm, isdir);

			if ((allowed & mask) == mask)
				mode |= perm << (3 * i);
		}
	}
	return mode;
}

/* What the VFS can evaluate.  A name without a local id is -EOVERFLOW. */
static int nfs4_acl_valid(const struct nfs4_acl *acl, umode_t mode)
{
	const struct nfs4_ace *ace;

	if (S_ISLNK(mode))
		return -EOPNOTSUPP;
	if (acl->naces > NFS4_ACL_MAX_ACES)
		return -EFBIG;
	for (ace = acl->aces; ace < acl->aces + acl->naces; ace++) {
		if (ace->type != NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE &&
		    ace->type != NFS4_ACE_ACCESS_DENIED_ACE_TYPE)
			return -EINVAL;
		if (ace->flag & ~NFS4_ACE_KNOWN_FLAGS ||
		    ace->access_mask & ~NFS4_ACE_MASK_ALL)
			return -EINVAL;
		if (ace->flag & NFS4_ACE_INHERIT_FLAGS && !S_ISDIR(mode))
			return -EINVAL;
		/* Inherit only, but by nothing. */
		if ((ace->flag & NFS4_ACE_INHERIT_FLAGS) ==
		    NFS4_ACE_INHERIT_ONLY_ACE)
			return -EINVAL;
		switch (ace->whotype) {
		case NFS4_ACL_WHO_NAMED:
			if (ace->flag & NFS4_ACE_IDENTIFIER_GROUP ?
			    !gid_valid(ace->who_gid) : !uid_valid(ace->who_uid))
				return -EOVERFLOW;
			break;
		case NFS4_ACL_WHO_SID:
		case NFS4_ACL_WHO_OWNER:
		case NFS4_ACL_WHO_GROUP:
		case NFS4_ACL_WHO_EVERYONE:
			break;
		default:
			return -EOVERFLOW;
		}
	}
	return 0;
}

/**
 * nfs4_acl_inode_get - get the ACL that counts, for ->get_acl()
 * @inode: the inode
 *
 * An ACE with only a SID has this as its who_str.  One with an id as well is
 * shown with the id, so its SID is lost if the ACL is set again.
 *
 * Return: a copy, or an ACL that says the same as the mode if there is none.
 */
struct nfs4_acl *nfs4_acl_inode_get(struct inode *inode)
{
	struct nfs4_inode_acl *ia = nfs4_inode_acl_get(inode);
	size_t naces = ia ? ia->acl->naces : nfs4_acl_limit_max(0);
	struct nfs4_acl none = {}, *acl;
	struct nfs4_ace *ace;
	size_t nstr = 0, i;
	char *str;

	for (i = 0; ia && i < naces; i++)
		nstr += ia->acl->aces[i].whotype == NFS4_ACL_WHO_SID;
	acl = kvzalloc(size_add(struct_size(acl, aces, naces),
				size_mul(nstr, NFS4_SID_STRSIZE)), GFP_KERNEL);
	if (!acl) {
		acl = ERR_PTR(-ENOMEM);
		goto out;
	}
	if (!ia) {
		nfs4_acl_limit(acl, &none, inode->i_mode, inode->i_uid,
			       inode->i_gid);
		return acl;
	}
	memcpy(acl, ia->acl, struct_size(acl, aces, naces));
	str = (char *)&acl->aces[naces];
	for (ace = acl->aces; ace < acl->aces + naces; ace++) {
		if (ace->whotype == NFS4_ACL_WHO_SID) {
			ace->whotype = NFS4_ACL_WHO_STRING;
			ace->who_str = str;
			ace->who_strlen =
				nfs4_sid_print(&ia->sids->sid[ace->sid - 1],
					       str, NFS4_SID_STRSIZE);
			str += NFS4_SID_STRSIZE;
		}
		ace->sid = 0;
	}
out:
	nfs4_inode_acl_put(ia);
	return acl;
}
EXPORT_SYMBOL_GPL(nfs4_acl_inode_get);

static int __nfs4_acl_inode_set(const struct mnt_idmap *idmap,
				struct inode *inode, const struct nfs4_acl *acl,
				const struct nfs4_acl_sids *sids)
{
	struct nfs4_inode_acl *ia, *old;
	umode_t mode = inode->i_mode;
	int error;

	if (!inode_owner_or_capable(idmap, inode)) {
		old = rcu_dereference_protected(inode->i_nfs4_acl, true);
		if (!old || nfs4_acl_check(idmap, inode, old,
					   NFS4_ACE_WRITE_ACL, 0))
			return -EPERM;
	}
	if (!acl) {
		nfs4_inode_acl_replace(inode, NULL);
		goto changed;
	}
	error = nfs4_acl_valid(acl, mode);
	if (error)
		return error;
	ia = nfs4_inode_acl_alloc(acl, sids, false);
	if (!ia)
		return -ENOMEM;
	mode = (mode & ~0777) | nfs4_acl_to_mode(acl, S_ISDIR(mode));
	if (!in_group_or_capable(idmap, inode,
				 i_gid_into_vfsgid(idmap, inode)))
		mode &= ~S_ISGID;
	nfs4_inode_acl_replace(inode, ia);
	inode->i_mode = mode;
changed:
	inode_set_ctime_current(inode);
	if (IS_I_VERSION(inode))
		inode_inc_iversion(inode);
	return 0;
}

/* Room for as many SIDs as there are ACEs, and none in it yet. */
static struct nfs4_acl_sids *nfs4_acl_sids_alloc(u32 naces)
{
	return kvzalloc(struct_size_t(struct nfs4_acl_sids, sid, naces),
			GFP_KERNEL);
}

/* On failure @ace is as it was. */
static int nfs4_ace_add_sid(struct nfs4_ace *ace, struct nfs4_acl_sids *sids,
			    const char *str, u32 len)
{
	struct nfs4_sid sid;
	int error;

	error = nfs4_sid_parse(&sid, str, len);
	if (error)
		return error;
	ace->sid = ++sids->nr;
	sids->sid[ace->sid - 1] = sid;
	return 0;
}

/**
 * nfs4_acl_inode_set - set the ACL and the mode that it gives, for ->set_acl()
 * @idmap: idmap of the mount
 * @inode: the inode, locked
 * @acl: the ACL, or NULL to remove it and leave the mode
 *
 * The mode no longer limits the ACL after this.  A who_str can be a SID, see
 * nfs4_sid_parse().  Any other is refused.
 *
 * Return: 0 or a negative errno
 */
int nfs4_acl_inode_set(const struct mnt_idmap *idmap, struct inode *inode,
		       const struct nfs4_acl *acl)
{
	struct nfs4_acl_sids *sids;
	struct nfs4_acl *copy;
	struct nfs4_ace *ace;
	int error = -ENOMEM;

	if (!acl)
		return __nfs4_acl_inode_set(idmap, inode, NULL, NULL);
	if (acl->naces > NFS4_ACL_MAX_ACES)
		return -EFBIG;
	copy = kvmemdup(acl, struct_size(acl, aces, acl->naces), GFP_KERNEL);
	sids = nfs4_acl_sids_alloc(acl->naces);
	if (!copy || !sids)
		goto out;
	for (ace = copy->aces; ace < copy->aces + copy->naces; ace++) {
		ace->sid = 0;
		if (ace->whotype == NFS4_ACL_WHO_STRING &&
		    !nfs4_ace_add_sid(ace, sids, ace->who_str, ace->who_strlen))
			ace->whotype = NFS4_ACL_WHO_SID;
	}
	error = __nfs4_acl_inode_set(idmap, inode, copy,
				     sids->nr ? sids : NULL);
out:
	kvfree(sids);
	kvfree(copy);
	return error;
}
EXPORT_SYMBOL_GPL(nfs4_acl_inode_set);

/**
 * nfs4_acl_setattr_prepare - make the ACL that counts after a setattr
 * @idmap: idmap of the mount
 * @inode: the inode, locked
 * @attr: the new attributes
 *
 * The filesystem calls this before it changes anything, since it can fail, and
 * nfs4_acl_setattr_commit() after setattr_copy().
 *
 * chmod makes the mode limit the ACL.  Clearing the set-user-ID and
 * set-group-ID bits alone does not: a write to the file does that too, and
 * must not take from the writer what the ACL gives.
 *
 * Return: something for nfs4_acl_setattr_commit(), or an ERR_PTR
 */
struct nfs4_inode_acl *nfs4_acl_setattr_prepare(const struct mnt_idmap *idmap,
						struct inode *inode,
						const struct iattr *attr)
{
	struct nfs4_inode_acl *old, *new;
	umode_t mode = inode->i_mode;
	kuid_t uid = inode->i_uid;
	kgid_t gid = inode->i_gid;
	bool limited;

	old = rcu_dereference_protected(inode->i_nfs4_acl, true);
	if (!old)
		return NULL;
	limited = old->limited;
	if (attr->ia_valid & ATTR_MODE) {
		umode_t changed = (mode ^ attr->ia_mode) & S_IALLUGO;

		if (!changed || changed & ~(S_ISUID | S_ISGID) ||
		    changed & attr->ia_mode)
			limited = true;
		mode = (mode & S_IFMT) | (attr->ia_mode & S_IALLUGO);
	}
	if (attr->ia_valid & ATTR_UID)
		uid = from_vfsuid(idmap, i_user_ns(inode), attr->ia_vfsuid);
	if (attr->ia_valid & ATTR_GID)
		gid = from_vfsgid(idmap, i_user_ns(inode), attr->ia_vfsgid);
	if (!limited || (old->limited && !((mode ^ inode->i_mode) & 0777) &&
			 uid_eq(uid, inode->i_uid) &&
			 gid_eq(gid, inode->i_gid))) {
		refcount_inc(&old->ref);
		return old;
	}
	new = nfs4_inode_acl_alloc(old->stored, old->sids, true);
	if (!new)
		return ERR_PTR(-ENOMEM);
	nfs4_acl_limit(new->acl, new->stored, mode, uid, gid);
	return new;
}
EXPORT_SYMBOL_GPL(nfs4_acl_setattr_prepare);

void nfs4_acl_setattr_commit(struct inode *inode, struct nfs4_inode_acl *ia)
{
	nfs4_inode_acl_replace(inode, ia);
}
EXPORT_SYMBOL_GPL(nfs4_acl_setattr_commit);

/* setattr failed in between. */
void nfs4_acl_setattr_abort(struct nfs4_inode_acl *ia)
{
	nfs4_inode_acl_put(ia);
}
EXPORT_SYMBOL_GPL(nfs4_acl_setattr_abort);

/*
 * What a new file gets from @ace of its directory.  An ACE of a directory that
 * is also passed on is split, since the mode only applies to the new one.
 */
static void nfs4_ace_inherit(struct nfs4_acl *new, const struct nfs4_ace *ace,
			     umode_t mode)
{
	const bool isdir = S_ISDIR(mode);
	const u32 all = nfs4_mask_from_perm(7, isdir);
	unsigned int perm = mode >> 3 & 7;
	struct nfs4_ace *n;

	if (isdir && !(ace->flag & NFS4_ACE_NO_PROPAGATE_INHERIT_ACE) &&
	    ace->flag & (NFS4_ACE_FILE_INHERIT_ACE |
			 NFS4_ACE_DIRECTORY_INHERIT_ACE)) {
		n = &new->aces[new->naces++];
		*n = *ace;
		n->flag |= NFS4_ACE_INHERIT_ONLY_ACE;
	}
	if (!(ace->flag & (isdir ? NFS4_ACE_DIRECTORY_INHERIT_ACE :
				   NFS4_ACE_FILE_INHERIT_ACE)))
		return;
	n = &new->aces[new->naces++];
	*n = *ace;
	n->flag &= ~NFS4_ACE_INHERIT_FLAGS;
	if (ace->type != NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE)
		return;
	if (ace->whotype == NFS4_ACL_WHO_OWNER)
		perm = mode >> 6 & 7;
	else if (ace->whotype == NFS4_ACL_WHO_EVERYONE)
		perm = mode & 7;
	n->access_mask &= ~all | nfs4_mask_from_perm(perm, isdir);
}

/**
 * nfs4_acl_create - give a new inode its ACL and mode
 * @dir: the directory
 * @inode: the new inode, with the mode that was asked for
 *
 * If @dir has ACEs to inherit, the new ACL is made of these.  The mode that was
 * asked for is taken off it and the umask is not used, as with a default POSIX
 * ACL.  Otherwise there is no ACL and the umask applies.
 *
 * Return: 0 or a negative errno
 */
int nfs4_acl_create(struct inode *dir, struct inode *inode)
{
	umode_t mode = inode->i_mode;
	struct nfs4_inode_acl *pa, *ia;
	struct nfs4_acl *acl;
	int error = 0;
	u32 i;

	if (S_ISLNK(mode))
		return 0;
	pa = nfs4_inode_acl_get(dir);
	if (!pa)
		goto umask;
	acl = kvzalloc(struct_size(acl, aces, 2 * (size_t)pa->stored->naces),
		       GFP_KERNEL);
	if (!acl) {
		error = -ENOMEM;
		goto out;
	}
	for (i = 0; i < pa->stored->naces; i++)
		nfs4_ace_inherit(acl, &pa->stored->aces[i], mode);
	if (!acl->naces) {
		kvfree(acl);
		goto umask;
	}
	if (acl->naces > NFS4_ACL_MAX_ACES) {
		error = -EFBIG;
		goto out_free;
	}
	ia = nfs4_inode_acl_alloc(acl, pa->sids, false);
	if (!ia) {
		error = -ENOMEM;
		goto out_free;
	}
	inode->i_mode = (mode & ~0777) | nfs4_acl_to_mode(acl, S_ISDIR(mode));
	nfs4_inode_acl_replace(inode, ia);
out_free:
	kvfree(acl);
	goto out;
umask:
	inode->i_mode = mode & ~current_umask();
out:
	nfs4_inode_acl_put(pa);
	return error;
}
EXPORT_SYMBOL_GPL(nfs4_acl_create);

/*
 * The xattr is the XDR of an nfsace4<>, as the NFSv4 client has it.  Users and
 * groups are numbers in the caller's user namespace, a SID as nfs4_sid_parse()
 * takes it, or both with a "+" between them, the number first.
 */
static const struct {
	const char	*name;
	int		whotype;
} nfs4_acl_who[] = {
	{ "OWNER@",	NFS4_ACL_WHO_OWNER },
	{ "GROUP@",	NFS4_ACL_WHO_GROUP },
	{ "EVERYONE@",	NFS4_ACL_WHO_EVERYONE },
};

static int nfs4_ace_who_from_xattr(struct nfs4_ace *ace,
				   struct nfs4_acl_sids *sids, const char *who,
				   u32 len)
{
	char buf[sizeof("4294967295")];
	const char *plus;
	int i, error;
	u32 id;

	for (i = 0; i < ARRAY_SIZE(nfs4_acl_who); i++) {
		if (len != strlen(nfs4_acl_who[i].name) ||
		    memcmp(who, nfs4_acl_who[i].name, len))
			continue;
		ace->whotype = nfs4_acl_who[i].whotype;
		return 0;
	}
	if (len && *who == 'S') {
		ace->whotype = NFS4_ACL_WHO_SID;
		return nfs4_ace_add_sid(ace, sids, who, len);
	}
	plus = memchr(who, '+', len);
	if (plus) {
		error = nfs4_ace_add_sid(ace, sids, plus + 1,
					 len - (plus + 1 - who));
		if (error)
			return error;
		len = plus - who;
	}
	/* Only digits: kstrtou32() also takes a sign and a newline. */
	if (!len || len >= sizeof(buf))
		return -EINVAL;
	for (i = 0; i < len; i++)
		if (!isdigit(who[i]))
			return -EINVAL;
	memcpy(buf, who, len);
	buf[len] = '\0';
	if (kstrtou32(buf, 10, &id))
		return -EINVAL;
	ace->whotype = NFS4_ACL_WHO_NAMED;
	if (ace->flag & NFS4_ACE_IDENTIFIER_GROUP) {
		ace->who_gid = make_kgid(current_user_ns(), id);
		return gid_valid(ace->who_gid) ? 0 : -EINVAL;
	}
	ace->who_uid = make_kuid(current_user_ns(), id);
	return uid_valid(ace->who_uid) ? 0 : -EINVAL;
}

static struct nfs4_acl *nfs4_acl_from_xattr(const void *value, size_t size,
					    struct nfs4_acl_sids **sidsp)
{
	const u8 *p = value, *end = p + size;
	struct nfs4_acl_sids *sids;
	struct nfs4_acl *acl;
	u32 naces, i, len;
	int error;

	if (size < 4)
		return ERR_PTR(-EINVAL);
	naces = get_unaligned_be32(p);
	p += 4;
	if (naces > NFS4_ACL_MAX_ACES)
		return ERR_PTR(-EFBIG);
	acl = kvzalloc(struct_size(acl, aces, naces), GFP_KERNEL);
	sids = nfs4_acl_sids_alloc(naces);
	error = -ENOMEM;
	if (!acl || !sids)
		goto fail;
	acl->naces = naces;
	error = -EINVAL;
	for (i = 0; i < naces; i++) {
		struct nfs4_ace *ace = &acl->aces[i];

		if (end - p < 16)
			goto fail;
		ace->type = get_unaligned_be32(p);
		ace->flag = get_unaligned_be32(p + 4);
		ace->access_mask = get_unaligned_be32(p + 8);
		len = get_unaligned_be32(p + 12);
		p += 16;
		/* The length first: rounding it up can wrap. */
		if (len > end - p || round_up(len, 4) > end - p)
			goto fail;
		error = nfs4_ace_who_from_xattr(ace, sids, p, len);
		if (error)
			goto fail;
		error = -EINVAL;
		p += round_up(len, 4);
	}
	if (p == end) {
		*sidsp = sids;
		return acl;
	}
fail:
	kvfree(sids);
	kvfree(acl);
	return ERR_PTR(error);
}

/* Returns the length, and writes no more than fits. */
static int nfs4_ace_who_to_xattr(const struct nfs4_ace *ace,
				 const struct nfs4_acl_sids *sids, char *buf,
				 size_t size)
{
	int i, len;

	for (i = 0; i < ARRAY_SIZE(nfs4_acl_who); i++)
		if (ace->whotype == nfs4_acl_who[i].whotype)
			return snprintf(buf, size, "%s", nfs4_acl_who[i].name);
	if (ace->whotype == NFS4_ACL_WHO_SID)
		return nfs4_sid_print(&sids->sid[ace->sid - 1], buf, size);
	len = scnprintf(buf, size, "%u%s",
			ace->flag & NFS4_ACE_IDENTIFIER_GROUP ?
			from_kgid_munged(current_user_ns(), ace->who_gid) :
			from_kuid_munged(current_user_ns(), ace->who_uid),
			ace->sid ? "+" : "");
	if (ace->sid)
		len += nfs4_sid_print(&sids->sid[ace->sid - 1], buf + len,
				      size - len);
	return len;
}

static ssize_t nfs4_acl_to_xattr(const struct nfs4_acl *acl,
				 const struct nfs4_acl_sids *sids, void *buffer,
				 size_t size)
{
	const struct nfs4_ace *ace;
	u8 *p = buffer;
	char who[sizeof("4294967295+") + NFS4_SID_STRSIZE];
	size_t need = 4;

	if (buffer && size < need)
		return -ERANGE;
	if (buffer)
		put_unaligned_be32(acl->naces, p);
	for (ace = acl->aces; ace < acl->aces + acl->naces; ace++) {
		u32 len = nfs4_ace_who_to_xattr(ace, sids, who,
						sizeof(who));
		size_t at = need;

		need += 16 + round_up(len, 4);
		if (!buffer)
			continue;
		if (size < need)
			return -ERANGE;
		put_unaligned_be32(ace->type, p + at);
		put_unaligned_be32(ace->flag, p + at + 4);
		put_unaligned_be32(ace->access_mask, p + at + 8);
		put_unaligned_be32(len, p + at + 12);
		memset(p + at + 16, 0, round_up(len, 4));
		memcpy(p + at + 16, who, len);
	}
	return need;
}

static int nfs4_acl_xattr_get(const struct xattr_handler *handler,
			      struct dentry *dentry, struct inode *inode,
			      const char *name, void *buffer, size_t size)
{
	struct nfs4_inode_acl *ia;
	struct nfs4_acl *acl;
	ssize_t ret;

	if (!IS_NFS4ACL(inode) || S_ISLNK(inode->i_mode))
		return -EOPNOTSUPP;
	ia = nfs4_inode_acl_get(inode);
	if (ia) {
		ret = nfs4_acl_to_xattr(ia->acl, ia->sids, buffer, size);
		nfs4_inode_acl_put(ia);
		return ret;
	}
	acl = nfs4_acl_inode_get(inode);
	if (IS_ERR(acl))
		return PTR_ERR(acl);
	ret = nfs4_acl_to_xattr(acl, NULL, buffer, size);
	kvfree(acl);
	return ret;
}

static int nfs4_acl_xattr_set(const struct xattr_handler *handler,
			      const struct mnt_idmap *idmap,
			      struct dentry *dentry, struct inode *inode,
			      const char *name, const void *value, size_t size,
			      int flags)
{
	struct nfs4_acl_sids *sids = NULL;
	struct nfs4_acl *acl;
	int error;

	if (!IS_NFS4ACL(inode) || S_ISLNK(inode->i_mode))
		return -EOPNOTSUPP;
	if (!value)
		return __nfs4_acl_inode_set(idmap, inode, NULL, NULL);
	acl = nfs4_acl_from_xattr(value, size, &sids);
	if (IS_ERR(acl))
		return PTR_ERR(acl);
	error = __nfs4_acl_inode_set(idmap, inode, acl,
				     sids->nr ? sids : NULL);
	kvfree(sids);
	kvfree(acl);
	return error;
}

/* For a filesystem with SB_I_NFS4ACL.  It has to set SB_I_NOIDMAP as well. */
const struct xattr_handler nfs4_acl_xattr_handler = {
	.name	= XATTR_NAME_NFSV4_ACL,
	.get	= nfs4_acl_xattr_get,
	.set	= nfs4_acl_xattr_set,
};
EXPORT_SYMBOL_GPL(nfs4_acl_xattr_handler);

int nfs4_acl_listxattr(struct inode *inode, char **buffer,
		       ssize_t *remaining_size)
{
	if (!rcu_access_pointer(inode->i_nfs4_acl))
		return 0;
	return xattr_list_one(buffer, remaining_size, XATTR_NAME_NFSV4_ACL);
}
