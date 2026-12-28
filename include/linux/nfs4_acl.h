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
struct iattr;
struct inode;
struct mnt_idmap;
struct nfs4_inode_acl;
struct super_block;
struct xattr_handler;

/* What the VFS takes.  The limited ACL can be three times as long. */
#define NFS4_ACL_MAX_ACES 512

enum nfs4_acl_whotype {
	NFS4_ACL_WHO_NAMED = 0,
	NFS4_ACL_WHO_OWNER,
	NFS4_ACL_WHO_GROUP,
	NFS4_ACL_WHO_EVERYONE,
	NFS4_ACL_WHO_STRING,	/* a name with no local id */
	NFS4_ACL_WHO_SID,	/* only a SID; stays in fs/nfs4_acl.c */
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
	u32		sid;		/* fs/nfs4_acl.c only */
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

/* For a filesystem that leaves its ACLs to the VFS, with SB_I_NFS4ACL. */
struct nfs4_acl *nfs4_acl_inode_get(struct inode *inode);
int nfs4_acl_inode_set(const struct mnt_idmap *idmap, struct inode *inode,
		       const struct nfs4_acl *acl);
struct nfs4_inode_acl *nfs4_acl_setattr_prepare(const struct mnt_idmap *idmap,
						struct inode *inode,
						const struct iattr *attr);
void nfs4_acl_setattr_commit(struct inode *inode, struct nfs4_inode_acl *ia);
void nfs4_acl_setattr_abort(struct nfs4_inode_acl *ia);
int nfs4_acl_create(struct inode *dir, struct inode *inode);
extern const struct xattr_handler nfs4_acl_xattr_handler;

/* For the VFS */
int nfs4_acl_permission(const struct mnt_idmap *idmap, struct inode *inode,
			int mask);
void nfs4_inode_acl_free(struct inode *inode);
int nfs4_acl_listxattr(struct inode *inode, char **buffer,
		       ssize_t *remaining_size);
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

static inline struct nfs4_inode_acl *
nfs4_acl_setattr_prepare(const struct mnt_idmap *idmap, struct inode *inode,
			 const struct iattr *attr)
{
	return NULL;
}

static inline void nfs4_acl_setattr_commit(struct inode *inode,
					   struct nfs4_inode_acl *ia)
{
}

static inline void nfs4_acl_setattr_abort(struct nfs4_inode_acl *ia)
{
}

static inline int nfs4_acl_create(struct inode *dir, struct inode *inode)
{
	return 0;
}

static inline int nfs4_acl_permission(const struct mnt_idmap *idmap,
				      struct inode *inode, int mask)
{
	return -EAGAIN;
}

static inline void nfs4_inode_acl_free(struct inode *inode)
{
}

static inline int nfs4_acl_listxattr(struct inode *inode, char **buffer,
				     ssize_t *remaining_size)
{
	return 0;
}
#endif

#endif /* _LINUX_NFS4_ACL_H */
