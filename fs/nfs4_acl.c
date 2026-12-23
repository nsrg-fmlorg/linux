// SPDX-License-Identifier: GPL-2.0-only
/*
 * In-kernel access to the NFSv4 ACLs of a filesystem.
 *
 * The ACLs are only passed on here.  Evaluating them is up to the filesystem.
 */

#include <linux/export.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/fsnotify.h>
#include <linux/mnt_idmapping.h>
#include <linux/nfs4_acl.h>
#include <linux/security.h>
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
