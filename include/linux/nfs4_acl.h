/* SPDX-License-Identifier: GPL-2.0 */
/*
 * NFSv4 ACLs (RFC 8881 section 6) in memory, and how a filesystem that has
 * them offers them to the rest of the kernel.
 */
#ifndef _LINUX_NFS4_ACL_H
#define _LINUX_NFS4_ACL_H

#include <linux/err.h>
#include <linux/types.h>
#include <linux/uidgid.h>

#define XATTR_NAME_NFSV4_ACL "system.nfs4_acl"
#define XATTR_NAME_NFSV4_DACL "system.nfs4_dacl"
#define XATTR_NAME_NFSV4_SACL "system.nfs4_sacl"

struct dentry;
struct mnt_idmap;
struct super_block;

enum nfs4_acl_whotype {
	NFS4_ACL_WHO_NAMED = 0,
	NFS4_ACL_WHO_OWNER,
	NFS4_ACL_WHO_GROUP,
	NFS4_ACL_WHO_EVERYONE,
	NFS4_ACL_WHO_STRING,	/* a name with no local id */
};

enum nfs4_acl_type {
	NFS4ACL_NONE = 0,
	NFS4ACL_ACL,
	NFS4ACL_DACL,
	NFS4ACL_SACL,
};

struct nfs4_ace {
	u32		type;
	u32		flag;
	u32		access_mask;
	int		whotype;
	union {
		kuid_t	who_uid;
		kgid_t	who_gid;
		struct {
			const char	*who_str;
			u32		who_strlen;
		};
	};
};

struct nfs4_acl {
	u32		flag;		/* dacl and sacl only */
	u32		naces;
	struct nfs4_ace	aces[];
};

/**
 * struct nfs4_acl_operations - the NFSv4 ACLs of a filesystem
 * @supports: whether the filesystem has the attribute.  It can have a dacl
 *	without a sacl, or the other way round.
 * @aclsupport: the ACE types it takes, as ACL4_SUPPORT_* flags
 * @get_acl: see vfs_get_nfs4_acl().  The result is one kvmalloc() allocation,
 *	with any who_str in it.
 * @set_acl: see vfs_set_nfs4_acl_locked().  Called with the inode locked.  Who
 *	may set the ACL is up to the filesystem, which also keeps the ACL and
 *	the mode consistent (RFC 8881 section 6.4.1).
 *
 * A filesystem that has NFSv4 ACLs points s_nfs4_acl_op at these.  The ids in
 * an ACL are the filesystem's own.  @supports and @aclsupport must not sleep.
 */
struct nfs4_acl_operations {
	bool (*supports)(const struct super_block *sb, enum nfs4_acl_type type);
	u32 (*aclsupport)(const struct super_block *sb);
	struct nfs4_acl *(*get_acl)(struct dentry *dentry,
				    enum nfs4_acl_type type);
	int (*set_acl)(struct dentry *dentry, enum nfs4_acl_type type,
		       const struct nfs4_acl *acl);
};

#ifdef CONFIG_FS_NFS4_ACL
bool sb_has_nfs4_acl(const struct super_block *sb, enum nfs4_acl_type type);
u32 sb_nfs4_aclsupport(const struct super_block *sb);
struct nfs4_acl *vfs_get_nfs4_acl(struct dentry *dentry,
				  enum nfs4_acl_type type);
int vfs_set_nfs4_acl_locked(const struct mnt_idmap *idmap,
			    struct dentry *dentry, enum nfs4_acl_type type,
			    struct nfs4_acl *acl);
#else
static inline bool sb_has_nfs4_acl(const struct super_block *sb,
				   enum nfs4_acl_type type)
{
	return false;
}

static inline u32 sb_nfs4_aclsupport(const struct super_block *sb)
{
	return 0;
}

static inline struct nfs4_acl *vfs_get_nfs4_acl(struct dentry *dentry,
						enum nfs4_acl_type type)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static inline int vfs_set_nfs4_acl_locked(const struct mnt_idmap *idmap,
					  struct dentry *dentry,
					  enum nfs4_acl_type type,
					  struct nfs4_acl *acl)
{
	return -EOPNOTSUPP;
}
#endif

#endif /* _LINUX_NFS4_ACL_H */
