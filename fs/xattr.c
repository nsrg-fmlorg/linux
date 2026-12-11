// SPDX-License-Identifier: GPL-2.0-only
/*
  File: fs/xattr.c

  Extended attribute handling.

  Copyright (C) 2001 by Andreas Gruenbacher <a.gruenbacher@computer.org>
  Copyright (C) 2001 SGI - Silicon Graphics, Inc <linux-xfs@oss.sgi.com>
  Copyright (c) 2004 Red Hat, Inc., James Morris <jmorris@redhat.com>
 */
#include <linux/fs.h>
#include <linux/filelock.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/xattr.h>
#include <linux/nfs4.h>
#include <linux/sunrpc/xdr.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/security.h>
#include <linux/syscalls.h>
#include <linux/export.h>
#include <linux/fsnotify.h>
#include <linux/audit.h>
#include <linux/vmalloc.h>
#include <linux/posix_acl_xattr.h>
#include <linux/rhashtable.h>
#include <linux/overflow.h>
#include <linux/sysctl.h>

#include <linux/uaccess.h>

#include "internal.h"

struct sx_key {
	const struct list_head *parent;
	const char *name;
};

static const char *
strcmp_prefix(const char *a, const char *a_prefix)
{
	while (*a_prefix && *a == *a_prefix) {
		a++;
		a_prefix++;
	}
	return *a_prefix ? NULL : a;
}

/*
 * In order to implement different sets of xattr operations for each xattr
 * prefix, a filesystem should create a null-terminated array of struct
 * xattr_handler (one for each prefix) and hang a pointer to it off of the
 * s_xattr field of the superblock.
 */
#define for_each_xattr_handler(handlers, handler)		\
	if (handlers)						\
		for ((handler) = *(handlers)++;			\
			(handler) != NULL;			\
			(handler) = *(handlers)++)

/*
 * Find the xattr_handler with the matching prefix.
 */
static const struct xattr_handler *
xattr_resolve_name(struct inode *inode, const char **name)
{
	const struct xattr_handler * const *handlers = inode->i_sb->s_xattr;
	const struct xattr_handler *handler;

	if (!(inode->i_opflags & IOP_XATTR)) {
		if (unlikely(is_bad_inode(inode)))
			return ERR_PTR(-EIO);
		return ERR_PTR(-EOPNOTSUPP);
	}
	for_each_xattr_handler(handlers, handler) {
		const char *n;

		n = strcmp_prefix(*name, xattr_prefix(handler));
		if (n) {
			if (!handler->prefix ^ !*n) {
				if (*n)
					continue;
				return ERR_PTR(-EINVAL);
			}
			*name = n;
			return handler;
		}
	}
	return ERR_PTR(-EOPNOTSUPP);
}

/**
 * may_write_xattr - check whether inode allows writing xattr
 * @idmap: idmap of the mount the inode was found from
 * @inode: the inode on which to set an xattr
 *
 * Check whether the inode allows writing xattrs. Specifically, we can never
 * set or remove an extended attribute on a read-only filesystem  or on an
 * immutable / append-only inode.
 *
 * We also need to ensure that the inode has a mapping in the mount to
 * not risk writing back invalid i_{g,u}id values.
 *
 * Return: On success zero is returned. On error a negative errno is returned.
 */
int may_write_xattr(const struct mnt_idmap *idmap, struct inode *inode)
{
	if (IS_IMMUTABLE(inode))
		return -EPERM;
	if (IS_APPEND(inode))
		return -EPERM;
	if (HAS_UNMAPPED_ID(idmap, inode))
		return -EPERM;
	return 0;
}

static inline int xattr_permission_error(int mask)
{
	if (mask & MAY_WRITE)
		return -EPERM;
	return -ENODATA;
}

/*
 * Check permissions for extended attribute access.  This is a bit complicated
 * because different namespaces have very different rules.
 */
static int
xattr_permission(const struct mnt_idmap *idmap, struct inode *inode,
		 const char *name, int mask)
{
	if (mask & MAY_WRITE) {
		int ret;

		ret = may_write_xattr(idmap, inode);
		if (ret)
			return ret;
	}

	/*
	 * No restriction for security.* and system.* from the VFS.  Decision
	 * on these is left to the underlying filesystem / security module.
	 */
	if (!strncmp(name, XATTR_SECURITY_PREFIX, XATTR_SECURITY_PREFIX_LEN) ||
	    !strncmp(name, XATTR_SYSTEM_PREFIX, XATTR_SYSTEM_PREFIX_LEN))
		return 0;

	/*
	 * The trusted.* namespace can only be accessed by privileged users.
	 */
	if (!strncmp(name, XATTR_TRUSTED_PREFIX, XATTR_TRUSTED_PREFIX_LEN)) {
		if (!capable(CAP_SYS_ADMIN))
			return xattr_permission_error(mask);
		return 0;
	}

	/*
	 * In the user.* namespace, only regular files and directories can have
	 * extended attributes. For sticky directories, only the owner and
	 * privileged users can write attributes.
	 */
	if (!strncmp(name, XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN)) {
		switch (inode->i_mode & S_IFMT) {
		case S_IFREG:
			break;
		case S_IFDIR:
			if (!(inode->i_mode & S_ISVTX))
				break;
			if (!(mask & MAY_WRITE))
				break;
			if (inode_owner_or_capable(idmap, inode))
				break;
			return -EPERM;
		case S_IFSOCK:
			break;
		default:
			return xattr_permission_error(mask);
		}
	}

	return inode_permission(idmap, inode, mask);
}

/*
 * Look for any handler that deals with the specified namespace.
 */
int
xattr_supports_user_prefix(struct inode *inode)
{
	const struct xattr_handler * const *handlers = inode->i_sb->s_xattr;
	const struct xattr_handler *handler;

	if (!(inode->i_opflags & IOP_XATTR)) {
		if (unlikely(is_bad_inode(inode)))
			return -EIO;
		return -EOPNOTSUPP;
	}

	for_each_xattr_handler(handlers, handler) {
		if (!strncmp(xattr_prefix(handler), XATTR_USER_PREFIX,
			     XATTR_USER_PREFIX_LEN))
			return 0;
	}

	return -EOPNOTSUPP;
}
EXPORT_SYMBOL(xattr_supports_user_prefix);

int
__vfs_setxattr(const struct mnt_idmap *idmap, struct dentry *dentry,
	       struct inode *inode, const char *name, const void *value,
	       size_t size, int flags)
{
	const struct xattr_handler *handler;

	if (is_posix_acl_xattr(name))
		return -EOPNOTSUPP;

	handler = xattr_resolve_name(inode, &name);
	if (IS_ERR(handler))
		return PTR_ERR(handler);
	if (!handler->set)
		return -EOPNOTSUPP;
	if (size == 0)
		value = "";  /* empty EA, do not remove */
	return handler->set(handler, idmap, dentry, inode, name, value,
			    size, flags);
}
EXPORT_SYMBOL(__vfs_setxattr);

/**
 *  __vfs_setxattr_noperm - perform setxattr operation without performing
 *  permission checks.
 *
 *  @idmap: idmap of the mount the inode was found from
 *  @dentry: object to perform setxattr on
 *  @name: xattr name to set
 *  @value: value to set @name to
 *  @size: size of @value
 *  @flags: flags to pass into filesystem operations
 *
 *  returns the result of the internal setxattr or setsecurity operations.
 *
 *  This function requires the caller to lock the inode's i_rwsem before it
 *  is executed. It also assumes that the caller will make the appropriate
 *  permission checks.
 */
int __vfs_setxattr_noperm(const struct mnt_idmap *idmap,
			  struct dentry *dentry, const char *name,
			  const void *value, size_t size, int flags)
{
	struct inode *inode = dentry->d_inode;
	int error = -EAGAIN;
	int issec = !strncmp(name, XATTR_SECURITY_PREFIX,
				   XATTR_SECURITY_PREFIX_LEN);

	if (issec)
		inode->i_flags &= ~S_NOSEC;
	if (inode->i_opflags & IOP_XATTR) {
		error = __vfs_setxattr(idmap, dentry, inode, name, value,
				       size, flags);
		if (!error) {
			fsnotify_xattr(dentry);
			security_inode_post_setxattr(dentry, name, value,
						     size, flags);
		}
	} else {
		if (unlikely(is_bad_inode(inode)))
			return -EIO;
	}
	if (error == -EAGAIN) {
		error = -EOPNOTSUPP;

		if (issec) {
			const char *suffix = name + XATTR_SECURITY_PREFIX_LEN;

			error = security_inode_setsecurity(inode, suffix, value,
							   size, flags);
			if (!error)
				fsnotify_xattr(dentry);
		}
	}

	return error;
}

/**
 * __vfs_setxattr_locked - set an extended attribute while holding the inode
 * lock
 *
 *  @idmap: idmap of the mount of the target inode
 *  @dentry: object to perform setxattr on
 *  @name: xattr name to set
 *  @value: value to set @name to
 *  @size: size of @value
 *  @flags: flags to pass into filesystem operations
 *  @delegated_inode: on return, will contain an inode pointer that
 *  a delegation was broken on, NULL if none.
 */
int
__vfs_setxattr_locked(const struct mnt_idmap *idmap, struct dentry *dentry,
		      const char *name, const void *value, size_t size,
		      int flags, struct delegated_inode *delegated_inode)
{
	struct inode *inode = dentry->d_inode;
	int error;

	error = xattr_permission(idmap, inode, name, MAY_WRITE);
	if (error)
		return error;

	error = security_inode_setxattr(idmap, dentry, name, value, size,
					flags);
	if (error)
		goto out;

	error = try_break_deleg(inode, 0, delegated_inode);
	if (error)
		goto out;

	error = __vfs_setxattr_noperm(idmap, dentry, name, value,
				      size, flags);

out:
	return error;
}
EXPORT_SYMBOL_GPL(__vfs_setxattr_locked);

int
vfs_setxattr(const struct mnt_idmap *idmap, struct dentry *dentry,
	     const char *name, const void *value, size_t size, int flags)
{
	struct inode *inode = dentry->d_inode;
	struct delegated_inode delegated_inode = { };
	const void  *orig_value = value;
	int error;

	if (strcmp(name, XATTR_NAME_CAPS) == 0) {
		error = cap_convert_nscap(idmap, dentry, &value, size);
		if (error < 0)
			return error;
		size = error;
	}

retry_deleg:
	inode_lock(inode);
	error = __vfs_setxattr_locked(idmap, dentry, name, value, size,
				      flags, &delegated_inode);
	inode_unlock(inode);

	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}
	if (value != orig_value)
		kfree(value);

	return error;
}
EXPORT_SYMBOL_GPL(vfs_setxattr);

static const char *nfs4_acl_xattr_name(struct inode *inode,
				       enum nfs4_acl_type type)
{
	if (!IS_NFS4ACL(inode))
		return NULL;
	switch (type) {
	case NFS4ACL_ACL:
		return XATTR_NAME_NFSV4_ACL;
	case NFS4ACL_DACL:
		return IS_NFS41ACL(inode) ? XATTR_NAME_NFSV4_DACL : NULL;
	case NFS4ACL_SACL:
		return IS_NFS41ACL(inode) ? XATTR_NAME_NFSV4_SACL : NULL;
	case NFS4ACL_XDACL:
		return IS_NFS4XDACL(inode) ? XATTR_NAME_NFSV4_XDACL : NULL;
	case NFS4ACL_XACL:
		/* The acl, as far as the security modules are concerned. */
		return IS_NFS4XDACL(inode) ? XATTR_NAME_NFSV4_ACL : NULL;
	default:
		return NULL;
	}
}

/**
 * vfs_get_nfs4_acl - get an NFSv4 ACL of an inode
 * @idmap: idmap of the mount
 * @dentry: the dentry of the inode
 * @type: acl, dacl, sacl or xdacl
 *
 * The ACL is the one system.nfs4_acl presents, so LSMs are asked about that
 * attribute.  As with vfs_get_acl(), the ids are the filesystem's, and a
 * caller on an idmapped mount maps them with make_vfsuid() and
 * make_vfsgid().  The caller must kfree() the result.
 *
 * Return: the ACL, or an ERR_PTR.
 */
struct nfs4_acl *vfs_get_nfs4_acl(const struct mnt_idmap *idmap,
				  struct dentry *dentry,
				  enum nfs4_acl_type type)
{
	struct inode *inode = d_inode(dentry);
	const char *name = nfs4_acl_xattr_name(inode, type);
	int error;

	if (!name)
		return ERR_PTR(-EOPNOTSUPP);
	error = security_inode_getxattr(dentry, name);
	if (error)
		return ERR_PTR(error);
	return inode->i_op->get_nfs4_acl(idmap, dentry, type);
}
EXPORT_SYMBOL_GPL(vfs_get_nfs4_acl);

/*
 * Translate the ids of @acl from the mount's idmapping into the filesystem's,
 * as vfs_set_acl_idmapped_mnt() does for POSIX ACLs.
 */
static void vfs_set_nfs4_acl_idmapped_mnt(const struct mnt_idmap *idmap,
					  struct user_namespace *fs_userns,
					  struct nfs4_acl *acl)
{
	for (u32 i = 0; i < acl->naces; i++) {
		struct nfs4_ace *ace = &acl->aces[i];

		if (ace->whotype != NFS4_ACL_WHO_NAMED)
			continue;
		if (ace->flag & NFS4_ACE_IDENTIFIER_GROUP)
			ace->who_gid = from_vfsgid(idmap, fs_userns,
						   VFSGIDT_INIT(ace->who_gid));
		else
			ace->who_uid = from_vfsuid(idmap, fs_userns,
						   VFSUIDT_INIT(ace->who_uid));
	}
}

/**
 * vfs_set_nfs4_acl_locked - set an NFSv4 ACL of an inode
 * @idmap: idmap of the mount
 * @dentry: the dentry of the inode
 * @type: acl, dacl, sacl or xdacl
 * @acl: the ACL to set, with ids as seen through @idmap
 *
 * The ids of @acl are translated in place into the filesystem's, as
 * vfs_set_acl() does.  The caller holds the inode lock.  Who may set the ACL
 * is the filesystem's decision: the ACL itself can grant it to someone other
 * than the owner.  An extended principal comes in an xdacl only, unless
 * fs.nfs4_acl_legacy_extended says otherwise.
 *
 * Return: 0 or a negative errno.
 */
int vfs_set_nfs4_acl_locked(const struct mnt_idmap *idmap,
			    struct dentry *dentry, enum nfs4_acl_type type,
			    struct nfs4_acl *acl)
{
	struct inode *inode = d_inode(dentry);
	const char *name = nfs4_acl_xattr_name(inode, type);
	int error;

	if (!name)
		return -EOPNOTSUPP;
	if (nfs4_acl_type_hides_extended(type) && nfs4_acl_has_extended(acl))
		return -EINVAL;
	error = may_write_xattr(idmap, inode);
	if (error)
		return error;
	error = security_inode_setxattr(idmap, dentry, name, NULL, 0, 0);
	if (error)
		return error;
	vfs_set_nfs4_acl_idmapped_mnt(idmap, i_user_ns(inode), acl);
	error = inode->i_op->set_nfs4_acl(idmap, dentry, type, acl);
	if (error)
		return error;
	fsnotify_xattr(dentry);
	security_inode_post_setxattr(dentry, name, NULL, 0, 0);
	return 0;
}
EXPORT_SYMBOL_GPL(vfs_set_nfs4_acl_locked);

static ssize_t
xattr_getsecurity(const struct mnt_idmap *idmap, struct inode *inode,
		  const char *name, void *value, size_t size)
{
	void *buffer = NULL;
	ssize_t len;

	if (!value || !size) {
		len = security_inode_getsecurity(idmap, inode, name,
						 &buffer, false);
		goto out_noalloc;
	}

	len = security_inode_getsecurity(idmap, inode, name, &buffer,
					 true);
	if (len < 0)
		return len;
	if (size < len) {
		len = -ERANGE;
		goto out;
	}
	memcpy(value, buffer, len);
out:
	kfree(buffer);
out_noalloc:
	return len;
}

/*
 * vfs_getxattr_alloc - allocate memory, if necessary, before calling getxattr
 *
 * Allocate memory, if not already allocated, or re-allocate correct size,
 * before retrieving the extended attribute.  The xattr value buffer should
 * always be freed by the caller, even on error.
 *
 * Returns the result of alloc, if failed, or the getxattr operation.
 */
int
vfs_getxattr_alloc(const struct mnt_idmap *idmap, struct dentry *dentry,
		   const char *name, char **xattr_value, size_t xattr_size,
		   gfp_t flags)
{
	const struct xattr_handler *handler;
	struct inode *inode = dentry->d_inode;
	char *value = *xattr_value;
	int error;

	error = xattr_permission(idmap, inode, name, MAY_READ);
	if (error)
		return error;

	handler = xattr_resolve_name(inode, &name);
	if (IS_ERR(handler))
		return PTR_ERR(handler);
	if (!handler->get)
		return -EOPNOTSUPP;
	error = handler->get(handler, dentry, inode, name, NULL, 0);
	if (error < 0)
		return error;

	if (!value || (error > xattr_size)) {
		value = krealloc(*xattr_value, error + 1, flags);
		if (!value)
			return -ENOMEM;
		memset(value, 0, error + 1);
	}

	error = handler->get(handler, dentry, inode, name, value, error);
	*xattr_value = value;
	return error;
}

ssize_t
__vfs_getxattr(struct dentry *dentry, struct inode *inode, const char *name,
	       void *value, size_t size)
{
	const struct xattr_handler *handler;

	if (is_posix_acl_xattr(name))
		return -EOPNOTSUPP;

	handler = xattr_resolve_name(inode, &name);
	if (IS_ERR(handler))
		return PTR_ERR(handler);
	if (!handler->get)
		return -EOPNOTSUPP;
	return handler->get(handler, dentry, inode, name, value, size);
}
EXPORT_SYMBOL(__vfs_getxattr);

ssize_t
vfs_getxattr(const struct mnt_idmap *idmap, struct dentry *dentry,
	     const char *name, void *value, size_t size)
{
	struct inode *inode = dentry->d_inode;
	int error;

	error = xattr_permission(idmap, inode, name, MAY_READ);
	if (error)
		return error;

	error = security_inode_getxattr(dentry, name);
	if (error)
		return error;

	if (!strncmp(name, XATTR_SECURITY_PREFIX,
				XATTR_SECURITY_PREFIX_LEN)) {
		const char *suffix = name + XATTR_SECURITY_PREFIX_LEN;
		int ret = xattr_getsecurity(idmap, inode, suffix, value,
					    size);
		/*
		 * Only overwrite the return value if a security module
		 * is actually active.
		 */
		if (ret == -EOPNOTSUPP)
			goto nolsm;
		return ret;
	}
nolsm:
	return __vfs_getxattr(dentry, inode, name, value, size);
}
EXPORT_SYMBOL_GPL(vfs_getxattr);

/**
 * vfs_listxattr - retrieve \0 separated list of xattr names
 * @dentry: the dentry from whose inode the xattr names are retrieved
 * @list: buffer to store xattr names into
 * @size: size of the buffer
 *
 * This function returns the names of all xattrs associated with the
 * inode of @dentry.
 *
 * Note, for legacy reasons the vfs_listxattr() function lists POSIX
 * ACLs as well. Since POSIX ACLs are decoupled from IOP_XATTR the
 * vfs_listxattr() function doesn't check for this flag since a
 * filesystem could implement POSIX ACLs without implementing any other
 * xattrs.
 *
 * However, since all codepaths that remove IOP_XATTR also assign of
 * inode operations that either don't implement or implement a stub
 * ->listxattr() operation.
 *
 * Return: On success, the size of the buffer that was used. On error a
 *         negative error code.
 */
ssize_t
vfs_listxattr(struct dentry *dentry, char *list, size_t size)
{
	struct inode *inode = d_inode(dentry);
	ssize_t error;

	error = security_inode_listxattr(dentry);
	if (error)
		return error;

	if (inode->i_op->listxattr) {
		error = inode->i_op->listxattr(dentry, list, size);
	} else {
		ssize_t remaining = size;

		error = security_inode_listsecurity(inode, &list, &remaining);
		if (error)
			return error;
		error = size - remaining;
	}
	return error;
}
EXPORT_SYMBOL_GPL(vfs_listxattr);

int
__vfs_removexattr(const struct mnt_idmap *idmap, struct dentry *dentry,
		  const char *name)
{
	struct inode *inode = d_inode(dentry);
	const struct xattr_handler *handler;

	if (is_posix_acl_xattr(name))
		return -EOPNOTSUPP;

	handler = xattr_resolve_name(inode, &name);
	if (IS_ERR(handler))
		return PTR_ERR(handler);
	if (!handler->set)
		return -EOPNOTSUPP;
	return handler->set(handler, idmap, dentry, inode, name, NULL, 0,
			    XATTR_REPLACE);
}
EXPORT_SYMBOL(__vfs_removexattr);

/**
 * __vfs_removexattr_locked - set an extended attribute while holding the inode
 * lock
 *
 *  @idmap: idmap of the mount of the target inode
 *  @dentry: object to perform setxattr on
 *  @name: name of xattr to remove
 *  @delegated_inode: on return, will contain an inode pointer that
 *  a delegation was broken on, NULL if none.
 */
int
__vfs_removexattr_locked(const struct mnt_idmap *idmap,
			 struct dentry *dentry, const char *name,
			 struct delegated_inode *delegated_inode)
{
	struct inode *inode = dentry->d_inode;
	int error;

	error = xattr_permission(idmap, inode, name, MAY_WRITE);
	if (error)
		return error;

	error = security_inode_removexattr(idmap, dentry, name);
	if (error)
		goto out;

	error = try_break_deleg(inode, 0, delegated_inode);
	if (error)
		goto out;

	error = __vfs_removexattr(idmap, dentry, name);
	if (error)
		return error;

	fsnotify_xattr(dentry);
	security_inode_post_removexattr(dentry, name);

out:
	return error;
}
EXPORT_SYMBOL_GPL(__vfs_removexattr_locked);

int
vfs_removexattr(const struct mnt_idmap *idmap, struct dentry *dentry,
		const char *name)
{
	struct inode *inode = dentry->d_inode;
	struct delegated_inode delegated_inode = { };
	int error;

retry_deleg:
	inode_lock(inode);
	error = __vfs_removexattr_locked(idmap, dentry,
					 name, &delegated_inode);
	inode_unlock(inode);

	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}

	return error;
}
EXPORT_SYMBOL_GPL(vfs_removexattr);

int import_xattr_name(struct xattr_name *kname, const char __user *name)
{
	int error = strncpy_from_user(kname->name, name,
					sizeof(kname->name));
	if (error == 0 || error == sizeof(kname->name))
		return -ERANGE;
	if (error < 0)
		return error;
	return 0;
}

/*
 * Extended attribute SET operations
 */

int setxattr_copy(const char __user *name, struct kernel_xattr_ctx *ctx)
{
	int error;

	if (ctx->flags & ~(XATTR_CREATE|XATTR_REPLACE))
		return -EINVAL;

	error = import_xattr_name(ctx->kname, name);
	if (error)
		return error;

	if (ctx->size) {
		if (ctx->size > XATTR_SIZE_MAX)
			return -E2BIG;

		ctx->kvalue = vmemdup_user(ctx->cvalue, ctx->size);
		if (IS_ERR(ctx->kvalue)) {
			error = PTR_ERR(ctx->kvalue);
			ctx->kvalue = NULL;
		}
	}

	return error;
}

/*
 * The xattrs that present NFSv4 ACLs hold the XDR of the attribute, so that
 * nfs4-acl-tools works on them as it does over NFS.  A filesystem with
 * inode operations for the ACLs need not know the format.  One with its own
 * handler, as the NFS client has, keeps it: its value comes from the wire.
 */
static enum nfs4_acl_type nfs4_acl_xattr_type(struct inode *inode,
					      const char *name)
{
	enum nfs4_acl_type type;

	if (!IS_NFS4ACL(inode))
		return NFS4ACL_NONE;
	if (!strcmp(name, XATTR_NAME_NFSV4_ACL))
		type = NFS4ACL_ACL;
	else if (!strcmp(name, XATTR_NAME_NFSV4_DACL))
		type = NFS4ACL_DACL;
	else if (!strcmp(name, XATTR_NAME_NFSV4_SACL))
		type = NFS4ACL_SACL;
	else if (!strcmp(name, XATTR_NAME_NFSV4_XDACL))
		type = NFS4ACL_XDACL;
	else
		return NFS4ACL_NONE;
	if (!IS_ERR(xattr_resolve_name(inode, &name)))
		return NFS4ACL_NONE;
	return type;
}

/*
 * The ids are the filesystem's; give them as seen through @idmap, in the
 * caller's user namespace, as vfs_posix_acl_to_xattr() does.
 */
static int nfs4_ace_who(const struct mnt_idmap *idmap,
			struct user_namespace *fs_userns,
			const struct nfs4_ace *ace, char *num, const char **who)
{
	struct user_namespace *ns = current_user_ns();

	switch (ace->whotype) {
	case NFS4_ACL_WHO_OWNER:
		*who = "OWNER@";
		return 6;
	case NFS4_ACL_WHO_GROUP:
		*who = "GROUP@";
		return 6;
	case NFS4_ACL_WHO_EVERYONE:
		*who = "EVERYONE@";
		return 9;
	case NFS4_ACL_WHO_STRING:
		*who = ace->who_str;
		return ace->who_strlen;
	case NFS4_ACL_WHO_OWNER_RIGHTS:
	case NFS4_ACL_WHO_CREATOR_OWNER:
	case NFS4_ACL_WHO_CREATOR_GROUP:
		/* Only with CONFIG_FS_NFS4_ACL_OWNER_RIGHTS is there one. */
		*who = nfs4_acl_extended_name(ace->whotype);
		return *who ? strlen(*who) : 0;
	}
	*who = num;
	if (ace->flag & NFS4_ACE_IDENTIFIER_GROUP) {
		vfsgid_t vfsgid = make_vfsgid(idmap, fs_userns, ace->who_gid);

		return sprintf(num, "%u",
			       from_kgid_munged(ns, vfsgid_into_kgid(vfsgid)));
	} else {
		vfsuid_t vfsuid = make_vfsuid(idmap, fs_userns, ace->who_uid);

		return sprintf(num, "%u",
			       from_kuid_munged(ns, vfsuid_into_kuid(vfsuid)));
	}
}

static ssize_t do_get_nfs4_acl(const struct mnt_idmap *idmap,
			       struct dentry *dentry, enum nfs4_acl_type type,
			       void *value, size_t size)
{
	struct user_namespace *fs_userns = i_user_ns(d_inode(dentry));
	struct nfs4_acl *acl = vfs_get_nfs4_acl(idmap, dentry, type);
	char num[sizeof("4294967295")];
	const char *who;
	ssize_t len = 0;
	__be32 *p = value;
	u32 i;

	if (IS_ERR(acl))
		return PTR_ERR(acl);
	if (type != NFS4ACL_ACL)
		len += XDR_UNIT;
	len += XDR_UNIT;
	for (i = 0; i < acl->naces; i++)
		len += 4 * XDR_UNIT +
		       xdr_align_size(nfs4_ace_who(idmap, fs_userns,
						   &acl->aces[i], num, &who));
	if (!size)
		goto out;
	if (len > size) {
		len = -ERANGE;
		goto out;
	}
	if (type != NFS4ACL_ACL)
		*p++ = cpu_to_be32(acl->flag);
	*p++ = cpu_to_be32(acl->naces);
	for (i = 0; i < acl->naces; i++) {
		const struct nfs4_ace *ace = &acl->aces[i];
		int n = nfs4_ace_who(idmap, fs_userns, ace, num, &who);

		*p++ = cpu_to_be32(ace->type);
		*p++ = cpu_to_be32(ace->flag);
		*p++ = cpu_to_be32(ace->access_mask);
		p = xdr_encode_opaque(p, who, n);
	}
out:
	kfree(acl);
	return len;
}

static int nfs4_ace_set_who(struct nfs4_ace *ace, const char *who, u32 len,
			    char **strs)
{
	struct user_namespace *ns = current_user_ns();
	char num[sizeof("4294967295")];
	u32 id;

	ace->who_uid = INVALID_UID;
	if (len == 6 && !memcmp(who, "OWNER@", 6))
		ace->whotype = NFS4_ACL_WHO_OWNER;
	else if (len == 6 && !memcmp(who, "GROUP@", 6))
		ace->whotype = NFS4_ACL_WHO_GROUP;
	else if (len == 9 && !memcmp(who, "EVERYONE@", 9))
		ace->whotype = NFS4_ACL_WHO_EVERYONE;
	else
		ace->whotype = nfs4_acl_extended_whotype(who, len);
	if (ace->whotype != NFS4_ACL_WHO_NAMED) {
		/* RFC 8881 6.2.1.5 */
		ace->flag &= ~NFS4_ACE_IDENTIFIER_GROUP;
		return 0;
	}
	if (len && len < sizeof(num)) {
		memcpy(num, who, len);
		num[len] = '\0';
		if (!kstrtou32(num, 10, &id)) {
			if (ace->flag & NFS4_ACE_IDENTIFIER_GROUP) {
				ace->who_gid = make_kgid(ns, id);
				return gid_valid(ace->who_gid) ? 0 : -EINVAL;
			}
			ace->who_uid = make_kuid(ns, id);
			return uid_valid(ace->who_uid) ? 0 : -EINVAL;
		}
	}
	if (!len)
		return -EINVAL;
	ace->whotype = NFS4_ACL_WHO_STRING;
	ace->who_str = memcpy(*strs, who, len);
	ace->who_strlen = len;
	*strs += len;
	return 0;
}

static struct nfs4_acl *nfs4_acl_from_xattr(const void *value, size_t size,
					    enum nfs4_acl_type type)
{
	const __be32 *p = value, *end = p + size / XDR_UNIT;
	struct nfs4_acl *acl;
	u32 i, naces, flag = 0;
	char *strs;
	int ret;

	if (size % XDR_UNIT)
		return ERR_PTR(-EINVAL);
	if (type != NFS4ACL_ACL) {
		if (end == p)
			return ERR_PTR(-EINVAL);
		flag = be32_to_cpup(p++);
	}
	if (end == p)
		return ERR_PTR(-EINVAL);
	naces = be32_to_cpup(p++);
	/* An ACE is at least five words. */
	if (naces > (end - p) / 5)
		return ERR_PTR(-EINVAL);
	acl = kmalloc(struct_size(acl, aces, naces) + size, GFP_KERNEL);
	if (!acl)
		return ERR_PTR(-ENOMEM);
	acl->flag = flag;
	acl->naces = naces;
	strs = (char *)&acl->aces[naces];
	ret = -EINVAL;
	for (i = 0; i < naces; i++) {
		struct nfs4_ace *ace = &acl->aces[i];
		u32 len;

		if (end - p < 4)
			goto err;
		ace->type = be32_to_cpup(p++);
		ace->flag = be32_to_cpup(p++);
		ace->access_mask = be32_to_cpup(p++);
		len = be32_to_cpup(p++);
		if (len > (end - p) * XDR_UNIT)
			goto err;
		ret = nfs4_ace_set_who(ace, (const char *)p, len, &strs);
		if (ret)
			goto err;
		ret = -EINVAL;
		p += XDR_QUADLEN(len);
	}
	if (p != end)
		goto err;
	return acl;
err:
	kfree(acl);
	return ERR_PTR(ret);
}

static int do_set_nfs4_acl(const struct mnt_idmap *idmap, struct dentry *dentry,
			   enum nfs4_acl_type type, const void *value,
			   size_t size)
{
	struct inode *inode = d_inode(dentry);
	struct nfs4_acl *acl;
	int error;

	if (!value)
		return -EINVAL;
	acl = nfs4_acl_from_xattr(value, size, type);
	if (IS_ERR(acl))
		return PTR_ERR(acl);
	inode_lock(inode);
	error = vfs_set_nfs4_acl_locked(idmap, dentry, type, acl);
	inode_unlock(inode);
	kfree(acl);
	return error;
}

static int do_setxattr(const struct mnt_idmap *idmap, struct dentry *dentry,
		struct kernel_xattr_ctx *ctx)
{
	enum nfs4_acl_type type;

	if (is_posix_acl_xattr(ctx->kname->name))
		return do_set_acl(idmap, dentry, ctx->kname->name,
				  ctx->kvalue, ctx->size);

	type = nfs4_acl_xattr_type(d_inode(dentry), ctx->kname->name);
	if (type != NFS4ACL_NONE)
		return do_set_nfs4_acl(idmap, dentry, type, ctx->kvalue,
				       ctx->size);

	return vfs_setxattr(idmap, dentry, ctx->kname->name,
			ctx->kvalue, ctx->size, ctx->flags);
}

int file_setxattr(struct file *f, struct kernel_xattr_ctx *ctx)
{
	int error = mnt_want_write_file(f);

	if (!error) {
		audit_file(f);
		error = do_setxattr(file_mnt_idmap(f), f->f_path.dentry, ctx);
		mnt_drop_write_file(f);
	}
	return error;
}

int filename_setxattr(int dfd, struct filename *filename,
		      unsigned int lookup_flags, struct kernel_xattr_ctx *ctx)
{
	struct path path;
	int error;

retry:
	error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
	if (error)
		return error;
	error = mnt_want_write(path.mnt);
	if (!error) {
		error = do_setxattr(mnt_idmap(path.mnt), path.dentry, ctx);
		mnt_drop_write(path.mnt);
	}
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

static int path_setxattrat(int dfd, const char __user *pathname,
			   unsigned int at_flags, const char __user *name,
			   const void __user *value, size_t size, int flags)
{
	struct xattr_name kname;
	struct kernel_xattr_ctx ctx = {
		.cvalue	= value,
		.kvalue	= NULL,
		.size	= size,
		.kname	= &kname,
		.flags	= flags,
	};
	unsigned int lookup_flags = 0;
	int error;

	if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
		return -EINVAL;

	if (!(at_flags & AT_SYMLINK_NOFOLLOW))
		lookup_flags = LOOKUP_FOLLOW;

	error = setxattr_copy(name, &ctx);
	if (error)
		return error;

	CLASS(filename_maybe_null, filename)(pathname, at_flags);
	if (!filename && dfd >= 0) {
		CLASS(fd, f)(dfd);
		if (fd_empty(f))
			error = -EBADF;
		else
			error = file_setxattr(fd_file(f), &ctx);
	} else {
		error = filename_setxattr(dfd, filename, lookup_flags, &ctx);
	}
	kvfree(ctx.kvalue);
	return error;
}

SYSCALL_DEFINE6(setxattrat, int, dfd, const char __user *, pathname, unsigned int, at_flags,
		const char __user *, name, const struct xattr_args __user *, uargs,
		size_t, usize)
{
	struct xattr_args args = {};
	int error;

	BUILD_BUG_ON(sizeof(struct xattr_args) < XATTR_ARGS_SIZE_VER0);
	BUILD_BUG_ON(sizeof(struct xattr_args) != XATTR_ARGS_SIZE_LATEST);

	if (unlikely(usize < XATTR_ARGS_SIZE_VER0))
		return -EINVAL;
	if (usize > PAGE_SIZE)
		return -E2BIG;

	error = copy_struct_from_user(&args, sizeof(args), uargs, usize);
	if (error)
		return error;

	return path_setxattrat(dfd, pathname, at_flags, name,
			       u64_to_user_ptr(args.value), args.size,
			       args.flags);
}

SYSCALL_DEFINE5(setxattr, const char __user *, pathname,
		const char __user *, name, const void __user *, value,
		size_t, size, int, flags)
{
	return path_setxattrat(AT_FDCWD, pathname, 0, name, value, size, flags);
}

SYSCALL_DEFINE5(lsetxattr, const char __user *, pathname,
		const char __user *, name, const void __user *, value,
		size_t, size, int, flags)
{
	return path_setxattrat(AT_FDCWD, pathname, AT_SYMLINK_NOFOLLOW, name,
			       value, size, flags);
}

SYSCALL_DEFINE5(fsetxattr, int, fd, const char __user *, name,
		const void __user *,value, size_t, size, int, flags)
{
	return path_setxattrat(fd, NULL, AT_EMPTY_PATH, name,
			       value, size, flags);
}

/*
 * Extended attribute GET operations
 */
static ssize_t
do_getxattr(const struct mnt_idmap *idmap, struct dentry *d,
	struct kernel_xattr_ctx *ctx)
{
	ssize_t error;
	char *kname = ctx->kname->name;
	void *kvalue = NULL;
	enum nfs4_acl_type type;

	if (ctx->size) {
		if (ctx->size > XATTR_SIZE_MAX)
			ctx->size = XATTR_SIZE_MAX;
		kvalue = kvzalloc(ctx->size, GFP_KERNEL);
		if (!kvalue)
			return -ENOMEM;
	}

	type = nfs4_acl_xattr_type(d_inode(d), kname);
	if (is_posix_acl_xattr(kname))
		error = do_get_acl(idmap, d, kname, kvalue, ctx->size);
	else if (type != NFS4ACL_NONE)
		error = do_get_nfs4_acl(idmap, d, type, kvalue, ctx->size);
	else
		error = vfs_getxattr(idmap, d, kname, kvalue, ctx->size);
	if (error > 0) {
		if (ctx->size && copy_to_user(ctx->value, kvalue, error))
			error = -EFAULT;
	} else if (error == -ERANGE && ctx->size >= XATTR_SIZE_MAX) {
		/* The file system tried to returned a value bigger
		   than XATTR_SIZE_MAX bytes. Not possible. */
		error = -E2BIG;
	}

	kvfree(kvalue);
	return error;
}

ssize_t file_getxattr(struct file *f, struct kernel_xattr_ctx *ctx)
{
	audit_file(f);
	return do_getxattr(file_mnt_idmap(f), f->f_path.dentry, ctx);
}

ssize_t filename_getxattr(int dfd, struct filename *filename,
			  unsigned int lookup_flags, struct kernel_xattr_ctx *ctx)
{
	struct path path;
	ssize_t error;
retry:
	error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
	if (error)
		return error;
	error = do_getxattr(mnt_idmap(path.mnt), path.dentry, ctx);
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

static ssize_t path_getxattrat(int dfd, const char __user *pathname,
			       unsigned int at_flags, const char __user *name,
			       void __user *value, size_t size)
{
	struct xattr_name kname;
	struct kernel_xattr_ctx ctx = {
		.value    = value,
		.size     = size,
		.kname    = &kname,
		.flags    = 0,
	};
	ssize_t error;

	if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
		return -EINVAL;

	error = import_xattr_name(&kname, name);
	if (error)
		return error;

	CLASS(filename_maybe_null, filename)(pathname, at_flags);
	if (!filename && dfd >= 0) {
		CLASS(fd, f)(dfd);
		if (fd_empty(f))
			return -EBADF;
		return file_getxattr(fd_file(f), &ctx);
	} else {
		int lookup_flags = 0;
		if (!(at_flags & AT_SYMLINK_NOFOLLOW))
			lookup_flags = LOOKUP_FOLLOW;
		return filename_getxattr(dfd, filename, lookup_flags, &ctx);
	}
}

SYSCALL_DEFINE6(getxattrat, int, dfd, const char __user *, pathname, unsigned int, at_flags,
		const char __user *, name, struct xattr_args __user *, uargs, size_t, usize)
{
	struct xattr_args args = {};
	int error;

	BUILD_BUG_ON(sizeof(struct xattr_args) < XATTR_ARGS_SIZE_VER0);
	BUILD_BUG_ON(sizeof(struct xattr_args) != XATTR_ARGS_SIZE_LATEST);

	if (unlikely(usize < XATTR_ARGS_SIZE_VER0))
		return -EINVAL;
	if (usize > PAGE_SIZE)
		return -E2BIG;

	error = copy_struct_from_user(&args, sizeof(args), uargs, usize);
	if (error)
		return error;

	if (args.flags != 0)
		return -EINVAL;

	return path_getxattrat(dfd, pathname, at_flags, name,
			       u64_to_user_ptr(args.value), args.size);
}

SYSCALL_DEFINE4(getxattr, const char __user *, pathname,
		const char __user *, name, void __user *, value, size_t, size)
{
	return path_getxattrat(AT_FDCWD, pathname, 0, name, value, size);
}

SYSCALL_DEFINE4(lgetxattr, const char __user *, pathname,
		const char __user *, name, void __user *, value, size_t, size)
{
	return path_getxattrat(AT_FDCWD, pathname, AT_SYMLINK_NOFOLLOW, name,
			       value, size);
}

SYSCALL_DEFINE4(fgetxattr, int, fd, const char __user *, name,
		void __user *, value, size_t, size)
{
	return path_getxattrat(fd, NULL, AT_EMPTY_PATH, name, value, size);
}

/*
 * Extended attribute LIST operations
 */
static ssize_t
listxattr(struct dentry *d, char __user *list, size_t size)
{
	ssize_t error;
	char *klist = NULL;

	if (size) {
		if (size > XATTR_LIST_MAX)
			size = XATTR_LIST_MAX;
		klist = kvmalloc(size, GFP_KERNEL);
		if (!klist)
			return -ENOMEM;
	}

	error = vfs_listxattr(d, klist, size);
	if (error > 0) {
		if (size && copy_to_user(list, klist, error))
			error = -EFAULT;
	} else if (error == -ERANGE && size >= XATTR_LIST_MAX) {
		/* The file system tried to returned a list bigger
		   than XATTR_LIST_MAX bytes. Not possible. */
		error = -E2BIG;
	}

	kvfree(klist);

	return error;
}

static
ssize_t file_listxattr(struct file *f, char __user *list, size_t size)
{
	audit_file(f);
	return listxattr(f->f_path.dentry, list, size);
}

static
ssize_t filename_listxattr(int dfd, struct filename *filename,
			   unsigned int lookup_flags,
			   char __user *list, size_t size)
{
	struct path path;
	ssize_t error;
retry:
	error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
	if (error)
		return error;
	error = listxattr(path.dentry, list, size);
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

static ssize_t path_listxattrat(int dfd, const char __user *pathname,
				unsigned int at_flags, char __user *list,
				size_t size)
{
	int lookup_flags;

	if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
		return -EINVAL;

	CLASS(filename_maybe_null, filename)(pathname, at_flags);
	if (!filename) {
		CLASS(fd, f)(dfd);
		if (fd_empty(f))
			return -EBADF;
		return file_listxattr(fd_file(f), list, size);
	}

	lookup_flags = (at_flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;
	return filename_listxattr(dfd, filename, lookup_flags, list, size);
}

SYSCALL_DEFINE5(listxattrat, int, dfd, const char __user *, pathname,
		unsigned int, at_flags,
		char __user *, list, size_t, size)
{
	return path_listxattrat(dfd, pathname, at_flags, list, size);
}

SYSCALL_DEFINE3(listxattr, const char __user *, pathname, char __user *, list,
		size_t, size)
{
	return path_listxattrat(AT_FDCWD, pathname, 0, list, size);
}

SYSCALL_DEFINE3(llistxattr, const char __user *, pathname, char __user *, list,
		size_t, size)
{
	return path_listxattrat(AT_FDCWD, pathname, AT_SYMLINK_NOFOLLOW, list, size);
}

SYSCALL_DEFINE3(flistxattr, int, fd, char __user *, list, size_t, size)
{
	return path_listxattrat(fd, NULL, AT_EMPTY_PATH, list, size);
}

/*
 * Extended attribute REMOVE operations
 */
static long
removexattr(const struct mnt_idmap *idmap, struct dentry *d, const char *name)
{
	if (is_posix_acl_xattr(name))
		return vfs_remove_acl(idmap, d, name);
	return vfs_removexattr(idmap, d, name);
}

static int file_removexattr(struct file *f, struct xattr_name *kname)
{
	int error = mnt_want_write_file(f);

	if (!error) {
		audit_file(f);
		error = removexattr(file_mnt_idmap(f),
				    f->f_path.dentry, kname->name);
		mnt_drop_write_file(f);
	}
	return error;
}

static int filename_removexattr(int dfd, struct filename *filename,
				unsigned int lookup_flags, struct xattr_name *kname)
{
	struct path path;
	int error;

retry:
	error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
	if (error)
		return error;
	error = mnt_want_write(path.mnt);
	if (!error) {
		error = removexattr(mnt_idmap(path.mnt), path.dentry, kname->name);
		mnt_drop_write(path.mnt);
	}
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

static int path_removexattrat(int dfd, const char __user *pathname,
			      unsigned int at_flags, const char __user *name)
{
	struct xattr_name kname;
	unsigned int lookup_flags;
	int error;

	if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
		return -EINVAL;

	error = import_xattr_name(&kname, name);
	if (error)
		return error;

	CLASS(filename_maybe_null, filename)(pathname, at_flags);
	if (!filename) {
		CLASS(fd, f)(dfd);
		if (fd_empty(f))
			return -EBADF;
		return file_removexattr(fd_file(f), &kname);
	}
	lookup_flags = (at_flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;
	return filename_removexattr(dfd, filename, lookup_flags, &kname);
}

SYSCALL_DEFINE4(removexattrat, int, dfd, const char __user *, pathname,
		unsigned int, at_flags, const char __user *, name)
{
	return path_removexattrat(dfd, pathname, at_flags, name);
}

SYSCALL_DEFINE2(removexattr, const char __user *, pathname,
		const char __user *, name)
{
	return path_removexattrat(AT_FDCWD, pathname, 0, name);
}

SYSCALL_DEFINE2(lremovexattr, const char __user *, pathname,
		const char __user *, name)
{
	return path_removexattrat(AT_FDCWD, pathname, AT_SYMLINK_NOFOLLOW, name);
}

SYSCALL_DEFINE2(fremovexattr, int, fd, const char __user *, name)
{
	return path_removexattrat(fd, NULL, AT_EMPTY_PATH, name);
}

int xattr_list_one(char **buffer, ssize_t *remaining_size, const char *name)
{
	size_t len;

	len = strlen(name) + 1;
	if (*buffer) {
		if (*remaining_size < len)
			return -ERANGE;
		memcpy(*buffer, name, len);
		*buffer += len;
	}
	*remaining_size -= len;
	return 0;
}

/**
 * generic_listxattr - run through a dentry's xattr list() operations
 * @dentry: dentry to list the xattrs
 * @buffer: result buffer
 * @buffer_size: size of @buffer
 *
 * Combine the results of the list() operation from every xattr_handler in the
 * xattr_handler stack.
 *
 * Note that this will not include the entries for POSIX ACLs.
 */
ssize_t
generic_listxattr(struct dentry *dentry, char *buffer, size_t buffer_size)
{
	const struct xattr_handler *handler, * const *handlers = dentry->d_sb->s_xattr;
	ssize_t remaining_size = buffer_size;

	for_each_xattr_handler(handlers, handler) {
		int err;

		if (!handler->name || (handler->list && !handler->list(dentry)))
			continue;
		err = xattr_list_one(&buffer, &remaining_size, handler->name);
		if (err)
			return err;
	}

	return buffer_size - remaining_size;
}
EXPORT_SYMBOL(generic_listxattr);

/**
 * xattr_full_name  -  Compute full attribute name from suffix
 *
 * @handler:	handler of the xattr_handler operation
 * @name:	name passed to the xattr_handler operation
 *
 * The get and set xattr handler operations are called with the remainder of
 * the attribute name after skipping the handler's prefix: for example, "foo"
 * is passed to the get operation of a handler with prefix "user." to get
 * attribute "user.foo".  The full name is still "there" in the name though.
 *
 * Note: the list xattr handler operation when called from the vfs is passed a
 * NULL name; some file systems use this operation internally, with varying
 * semantics.
 */
const char *xattr_full_name(const struct xattr_handler *handler,
			    const char *name)
{
	size_t prefix_len = strlen(xattr_prefix(handler));

	return name - prefix_len;
}
EXPORT_SYMBOL(xattr_full_name);

/**
 * simple_xattr_space - estimate the memory used by a simple xattr
 * @name: the full name of the xattr
 * @size: the size of its value
 *
 * This takes no account of how much larger the two slab objects actually are:
 * that would depend on the slab implementation, when what is required is a
 * deterministic number, which grows with name length and size and quantity.
 *
 * Return: The approximate number of bytes of memory used by such an xattr.
 */
size_t simple_xattr_space(const char *name, size_t size)
{
	/*
	 * Use "40" instead of sizeof(struct simple_xattr), to return the
	 * same result on 32-bit and 64-bit, and even if simple_xattr grows.
	 */
	return 40 + size + strlen(name);
}

/**
 * simple_xattr_free - free an xattr object
 * @xattr: the xattr object
 *
 * Free the xattr object. Can handle @xattr being NULL.
 */
void simple_xattr_free(struct simple_xattr *xattr)
{
	if (xattr)
		kfree(xattr->name);
	kvfree(xattr);
}

static void simple_xattr_rcu_free(struct rcu_head *head)
{
	struct simple_xattr *xattr = container_of(head, struct simple_xattr, rcu);

	simple_xattr_free(xattr);
}

/**
 * simple_xattr_free_rcu - free an xattr object with RCU delay
 * @xattr: the xattr object
 *
 * Free the xattr object after an RCU grace period. This must be used when
 * the xattr was removed from a data structure that concurrent RCU readers
 * may still be traversing. Can handle @xattr being NULL.
 */
void simple_xattr_free_rcu(struct simple_xattr *xattr)
{
	if (xattr)
		call_rcu(&xattr->rcu, simple_xattr_rcu_free);
}

/**
 * simple_xattr_alloc - allocate new xattr object
 * @value: value of the xattr object
 * @size: size of @value
 *
 * Allocate a new xattr object and initialize respective members. The caller is
 * responsible for handling the name of the xattr.
 *
 * Return: New xattr object on success, NULL if @value is NULL, ERR_PTR on
 * failure.
 */
struct simple_xattr *simple_xattr_alloc(const void *value, size_t size)
{
	struct simple_xattr *new_xattr;
	size_t len;

	if (!value)
		return NULL;

	/* wrap around? */
	len = sizeof(*new_xattr) + size;
	if (len < sizeof(*new_xattr))
		return ERR_PTR(-ENOMEM);

	new_xattr = kvmalloc(len, GFP_KERNEL_ACCOUNT);
	if (!new_xattr)
		return ERR_PTR(-ENOMEM);

	new_xattr->size = size;
	memcpy(new_xattr->value, value, size);
	return new_xattr;
}

static u32 sx_hashfn(const char *name, const struct list_head *parent, u32 seed)
{
	return jhash(name, strlen(name), jhash(&parent, sizeof(parent), seed));
}

static u32 simple_xattr_hashfn(const void *data, u32 len, u32 seed)
{
	const struct sx_key *key = data;

	return sx_hashfn(key->name, key->parent, seed);
}

static u32 simple_xattr_obj_hashfn(const void *obj, u32 len, u32 seed)
{
	const struct simple_xattr *xattr = obj;

	return sx_hashfn(xattr->name, xattr->parent, seed);
}

static int simple_xattr_obj_cmpfn(struct rhashtable_compare_arg *arg,
				   const void *obj)
{
	const struct simple_xattr *xattr = obj;
	const struct sx_key *key = arg->key;

	return xattr->parent != key->parent || strcmp(xattr->name, key->name);
}

static const struct rhashtable_params simple_xattr_params = {
	.head_offset    = offsetof(struct simple_xattr, hash_node),
	.hashfn         = simple_xattr_hashfn,
	.obj_hashfn     = simple_xattr_obj_hashfn,
	.obj_cmpfn      = simple_xattr_obj_cmpfn,
	.automatic_shrinking = true,
};

/**
 * simple_xattr_get - get an xattr object
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @name: the name of the xattr to retrieve
 * @buffer: the buffer to store the value into
 * @size: the size of @buffer
 *
 * Try to find and retrieve the xattr object associated with @name.
 * If @buffer is provided store the value of @xattr in @buffer
 * otherwise just return the length. The size of @buffer is limited
 * to XATTR_SIZE_MAX which currently is 65536.
 *
 * Return: On success the length of the xattr value is returned. On error a
 * negative error code is returned.
 */
int simple_xattr_get(struct simple_xattr_cache *cache, struct list_head *xattrs,
		     const char *name, void *buffer, size_t size)
{
	struct simple_xattr *xattr;
	struct sx_key key = { .parent = xattrs, .name = name };
	struct rhashtable *ht = READ_ONCE(cache->ht);
	int ret = -ENODATA;

	if (!ht)
		return ret;

	guard(rcu)();
	xattr = rhashtable_lookup(ht, &key, simple_xattr_params);
	if (xattr) {
		ret = xattr->size;
		if (buffer) {
			if (size < xattr->size)
				ret = -ERANGE;
			else
				memcpy(buffer, xattr->value, xattr->size);
		}
	}
	return ret;
}

static struct rhashtable *simple_xattrs_lazy_alloc(struct simple_xattr_cache *cache,
						   const void *value, int flags)
{
	struct rhashtable *oldht, *ht = READ_ONCE(cache->ht);
	int err;

	if (unlikely(!ht)) {
		if (!value)
			return (flags & XATTR_REPLACE) ? ERR_PTR(-ENODATA) : NULL;

		ht = kzalloc_obj(*ht);
		if (!ht)
			return ERR_PTR(-ENOMEM);

		err = rhashtable_init(ht, &simple_xattr_params);
		if (err) {
			kfree(ht);
			return ERR_PTR(err);
		}

		/*
		 * Provides release semantics on success, so that use of a
		 * non-NULL READ_ONCE(cache->ht) will be ordered relative to the
		 * above initialization, due to implicit address dependency.
		 */
		oldht = cmpxchg_release(&cache->ht, NULL, ht);
		if (oldht) {
			/* Race lost */
			rhashtable_destroy(ht);
			kfree(ht);
			ht = oldht;
		}
	}
	return ht;
}

/**
 * simple_xattr_set - set an xattr object
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @name: the name of the xattr to retrieve
 * @value: the value to store along the xattr
 * @size: the size of @value
 * @flags: the flags determining how to set the xattr
 *
 * Set a new xattr object.
 * If @value is passed a new xattr object will be allocated. If XATTR_REPLACE
 * is specified in @flags a matching xattr object for @name must already exist.
 * If it does it will be replaced with the new xattr object. If it doesn't we
 * fail. If XATTR_CREATE is specified and a matching xattr does already exist
 * we fail. If it doesn't we create a new xattr. If @flags is zero we simply
 * insert the new xattr replacing any existing one.
 *
 * If @value is empty and a matching xattr object is found we delete it if
 * XATTR_REPLACE is specified in @flags or @flags is zero.
 *
 * If @value is empty and no matching xattr object for @name is found we do
 * nothing if XATTR_CREATE is specified in @flags or @flags is zero. For
 * XATTR_REPLACE we fail as mentioned above.
 *
 * Note: Callers must externally serialize writes. All current callers hold
 * the inode lock for write operations. The lookup->replace/remove sequence
 * is not atomic with respect to the rhashtable's per-bucket locking, but
 * is safe because writes are serialized by the caller.
 *
 * Return: On success, the removed or replaced xattr is returned, to be freed
 * by the caller; or NULL if none. On failure a negative error code is returned.
 */
struct simple_xattr *simple_xattr_set(struct simple_xattr_cache *cache, struct list_head *xattrs,
				      const char *name, const void *value,
				      size_t size, int flags)
{
	struct sx_key key = { .parent = xattrs, .name = name };
	struct simple_xattr *old_xattr = NULL;
	struct rhashtable *ht;
	int err;

	ht = simple_xattrs_lazy_alloc(cache, value, flags);
	if (IS_ERR_OR_NULL(ht))
		return ERR_CAST(ht);

	CLASS(simple_xattr, new_xattr)(value, size);
	if (IS_ERR(new_xattr))
		return new_xattr;

	if (new_xattr) {
		new_xattr->parent = xattrs;
		new_xattr->name = kstrdup(name, GFP_KERNEL_ACCOUNT);
		if (!new_xattr->name)
			return ERR_PTR(-ENOMEM);
	}

	/*
	 * Hash table lookup/replace/remove will grab RCU read lock themselves.
	 * This makes sure that hash table lookup is safe against concurrent
	 * modification on another inode.
	 */
	old_xattr = rhashtable_lookup_fast(ht, &key, simple_xattr_params);
	if (old_xattr) {
		/* Fail if XATTR_CREATE is requested and the xattr exists. */
		if (flags & XATTR_CREATE)
			return ERR_PTR(-EEXIST);

		if (new_xattr) {
			err = rhashtable_replace_fast(ht,
						      &old_xattr->hash_node,
						      &new_xattr->hash_node,
						      simple_xattr_params);
			if (err)
				return ERR_PTR(err);

			list_replace_rcu(&old_xattr->node, &new_xattr->node);
		} else {
			err = rhashtable_remove_fast(ht,
						     &old_xattr->hash_node,
						     simple_xattr_params);
			if (err)
				return ERR_PTR(err);

			list_del_rcu(&old_xattr->node);
		}
	} else {
		/* Fail if XATTR_REPLACE is requested but no xattr is found. */
		if (flags & XATTR_REPLACE)
			return ERR_PTR(-ENODATA);

		/*
		 * If XATTR_CREATE or no flags are specified together with a
		 * new value simply insert it.
		 */
		if (new_xattr) {
			err = rhashtable_insert_fast(ht,
						     &new_xattr->hash_node,
						     simple_xattr_params);
			if (err)
				return ERR_PTR(err);

			list_add_tail_rcu(&new_xattr->node, xattrs);
		}

		/*
		 * If XATTR_CREATE or no flags are specified and neither an
		 * old or new xattr exist then we don't need to do anything.
		 */
	}

	retain_and_null_ptr(new_xattr);
	return old_xattr;
}

static inline void simple_xattr_limits_dec(struct simple_xattr_limits *limits,
					   size_t size)
{
	atomic_sub(size, &limits->xattr_size);
	atomic_dec(&limits->nr_xattrs);
}

static inline int simple_xattr_limits_inc(struct simple_xattr_limits *limits,
					  size_t size)
{
	if (atomic_inc_return(&limits->nr_xattrs) > SIMPLE_XATTR_MAX_NR) {
		atomic_dec(&limits->nr_xattrs);
		return -ENOSPC;
	}

	if (atomic_add_return(size, &limits->xattr_size) <= SIMPLE_XATTR_MAX_SIZE)
		return 0;

	simple_xattr_limits_dec(limits, size);
	return -ENOSPC;
}

/**
 * simple_xattr_set_limited - set an xattr with per-inode user.* limits
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @limits: per-inode limit counters for user.* xattrs
 * @name: the name of the xattr to set or remove
 * @value: the value to store (NULL to remove)
 * @size: the size of @value
 * @flags: XATTR_CREATE, XATTR_REPLACE, or 0
 *
 * Like simple_xattr_set(), but enforces per-inode count and total value size
 * limits for user.* xattrs. Uses speculative pre-increment of the atomic
 * counters to avoid races without requiring external locks.
 *
 * Return: On success zero is returned. On failure a negative error code is
 * returned.
 */
int simple_xattr_set_limited(struct simple_xattr_cache *cache, struct list_head *xattrs,
			     struct simple_xattr_limits *limits,
			     const char *name, const void *value,
			     size_t size, int flags)
{
	struct simple_xattr *old_xattr;
	int ret;

	if (value) {
		ret = simple_xattr_limits_inc(limits, size);
		if (ret)
			return ret;
	}

	old_xattr = simple_xattr_set(cache, xattrs, name, value, size, flags);
	if (IS_ERR(old_xattr)) {
		if (value)
			simple_xattr_limits_dec(limits, size);
		return PTR_ERR(old_xattr);
	}
	if (old_xattr) {
		simple_xattr_limits_dec(limits, old_xattr->size);
		simple_xattr_free_rcu(old_xattr);
	}
	return 0;
}

static bool xattr_is_trusted(const char *name)
{
	return !strncmp(name, XATTR_TRUSTED_PREFIX, XATTR_TRUSTED_PREFIX_LEN);
}

static bool xattr_is_maclabel(const char *name)
{
	const char *suffix = name + XATTR_SECURITY_PREFIX_LEN;

	return !strncmp(name, XATTR_SECURITY_PREFIX,
			XATTR_SECURITY_PREFIX_LEN) &&
		security_ismaclabel(suffix);
}

/**
 * simple_xattr_list - list all xattr objects
 * @inode: inode from which to get the xattrs
 * @xattrs: the header of the xattr object
 * @buffer: the buffer to store all xattrs into
 * @size: the size of @buffer
 *
 * List all xattrs associated with @inode. If @buffer is NULL we returned
 * the required size of the buffer. If @buffer is provided we store the
 * xattrs value into it provided it is big enough.
 *
 * Note, the number of xattr names that can be listed with listxattr(2) is
 * limited to XATTR_LIST_MAX aka 65536 bytes. If a larger buffer is passed
 * then vfs_listxattr() caps it to XATTR_LIST_MAX and if more xattr names
 * are found it will return -E2BIG.
 *
 * Return: On success the required size or the size of the copied xattrs is
 * returned. On error a negative error code is returned.
 */
ssize_t simple_xattr_list(struct inode *inode, struct list_head *xattrs,
			  char *buffer, size_t size)
{
	bool trusted = ns_capable_noaudit(&init_user_ns, CAP_SYS_ADMIN);
	struct simple_xattr *xattr;
	ssize_t remaining_size = size;
	int err = 0;

	err = posix_acl_listxattr(inode, &buffer, &remaining_size);
	if (err)
		return err;

	err = security_inode_listsecurity(inode, &buffer, &remaining_size);
	if (err < 0)
		return err;

	if (buffer) {
		if (remaining_size < err)
			return -ERANGE;
		buffer += err;
	}
	remaining_size -= err;
	err = 0;

	if (!xattrs)
		return size - remaining_size;

	rcu_read_lock();
	list_for_each_entry_rcu(xattr, xattrs, node) {
		/* skip "trusted." attributes for unprivileged callers */
		if (!trusted && xattr_is_trusted(xattr->name))
			continue;

		/* skip MAC labels; these are provided by LSM above */
		if (xattr_is_maclabel(xattr->name))
			continue;

		err = xattr_list_one(&buffer, &remaining_size, xattr->name);
		if (err)
			break;
	}
	rcu_read_unlock();

	return err ? err : size - remaining_size;
}

/**
 * simple_xattr_add - add xattr objects
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @new_xattr: the xattr object to add
 *
 * Add an xattr object to @xattrs. This assumes no replacement or removal
 * of matching xattrs is wanted. Should only be called during inode
 * initialization when a few distinct initial xattrs are supposed to be set.
 *
 * Return: On success zero is returned. On failure a negative error code is
 * returned.
 */
int simple_xattr_add(struct simple_xattr_cache *cache, struct list_head *xattrs,
		     struct simple_xattr *new_xattr)
{
	struct rhashtable *ht;
	int err;

	ht = simple_xattrs_lazy_alloc(cache, new_xattr->value, 0);
	if (IS_ERR(ht))
		return PTR_ERR(ht);

	new_xattr->parent = xattrs;
	err = rhashtable_insert_fast(ht, &new_xattr->hash_node, simple_xattr_params);
	if (err)
		return err;

	list_add_tail_rcu(&new_xattr->node, xattrs);
	return 0;
}

/**
 * simple_xattr_add_limited - add an xattr object, charging per-inode limits
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @limits: per-inode limit counters
 * @new_xattr: the xattr object to add
 *
 * Like simple_xattr_add(), but also accounts @new_xattr against @limits so
 * that a later removal or replacement of it through simple_xattr_set_limited()
 * decrements counters that were actually incremented, rather than underflowing
 * them. Use this instead of simple_xattr_add() when seeding initial xattrs
 * that share a namespace with the limited set/remove path.
 *
 * Return: On success zero is returned. On failure a negative error code is
 * returned.
 */
int simple_xattr_add_limited(struct simple_xattr_cache *cache,
			     struct list_head *xattrs,
			     struct simple_xattr_limits *limits,
			     struct simple_xattr *new_xattr)
{
	int err;

	err = simple_xattr_limits_inc(limits, new_xattr->size);
	if (err)
		return err;

	err = simple_xattr_add(cache, xattrs, new_xattr);
	if (err)
		simple_xattr_limits_dec(limits, new_xattr->size);
	return err;
}

/**
 * simple_xattrs_free - free xattrs
 * @cache: anchor for the hash table
 * @xattrs: xattr header whose xattrs to destroy
 * @freed_space: approximate number of bytes of memory freed from @xattrs
 *
 * Destroy all xattrs in @xattrs. When this is called no one can hold a
 * reference to any of the xattrs anymore.
 */
void simple_xattrs_free(struct simple_xattr_cache *cache, struct list_head *xattrs,
			size_t *freed_space)
{
	if (freed_space)
		*freed_space = 0;

	while (!list_empty(xattrs)) {
		struct simple_xattr *xattr = list_first_entry(xattrs, typeof(*xattr), node);

		rhashtable_remove_fast(cache->ht, &xattr->hash_node, simple_xattr_params);
		list_del(&xattr->node);
		if (freed_space)
			*freed_space += simple_xattr_space(xattr->name, xattr->size);
		/*
		 * Free with RCU, since the xattr might still get accessed by
		 * the hash compare function
		 */
		simple_xattr_free_rcu(xattr);
	}
}

/**
 * simple_xattr_cache_cleanup - free the cache
 * @cache: anchor for the hash table
 *
 * Destroy the cache table, which was lazily allocated on adding the first xattr.
 */
void simple_xattr_cache_cleanup(struct simple_xattr_cache *cache)
{
	if (cache->ht) {
		WARN_ON(atomic_read(&cache->ht->nelems));
		rhashtable_destroy(cache->ht);
		kfree(cache->ht);
		cache->ht = NULL;
	}
}

#ifdef CONFIG_FS_NFS4_ACL_OWNER_RIGHTS
/*
 * What a filesystem with NFSv4 ACLs does about the principals that RFC 8881
 * does not have, for a caller that may not know them.
 *
 * Such a caller reads an ACL, cannot make sense of an entry, and writes back
 * what it understood: the entry is gone, or the whole ACL is.  So the ACL
 * types that RFC 8881 defines do not show these entries, and a write through
 * one of them leaves the entries where they were.  NFS4ACL_XDACL and
 * NFS4ACL_XACL show all and set what they are given.  RFC 8881 6.4.3.2 does the same with automatic
 * inheritance: the acl attribute does not carry ACE4_INHERITED_ACE, and a
 * client that sets it is taken not to understand the flags of the dacl.
 */

/*
 * 0 is not what RFC 8881 says: there the acl and dacl attributes return every
 * ACE (6.2.1, 6.4.3.2) and a SETATTR sets the ACL as given (6.4.1.2).  It is
 * deliberate, for the reason above.  1 puts the extended principals back
 * into the acl and the dacl, read and written as any other.
 */
static int sysctl_nfs4_acl_legacy_extended __read_mostly;

/**
 * nfs4_acl_type_hides_extended - whether an ACL of @type leaves them out
 * @type: the type the caller asked by
 *
 * A sacl has no ALLOW or DENY entry and so none of these to hide.
 */
bool nfs4_acl_type_hides_extended(enum nfs4_acl_type type)
{
	return (type == NFS4ACL_ACL || type == NFS4ACL_DACL) &&
	       !READ_ONCE(sysctl_nfs4_acl_legacy_extended);
}
EXPORT_SYMBOL(nfs4_acl_type_hides_extended);

bool nfs4_acl_has_extended(const struct nfs4_acl *acl)
{
	for (u32 i = 0; i < acl->naces; i++)
		if (nfs4_acl_who_is_extended(acl->aces[i].whotype))
			return true;
	return false;
}
EXPORT_SYMBOL(nfs4_acl_has_extended);

/**
 * nfs4_acl_hide_extended - drop the entries of extended principals
 * @acl: the whole ACL, about to be returned by a type that hides them
 *
 * The other entries keep their order.
 */
void nfs4_acl_hide_extended(struct nfs4_acl *acl)
{
	u32 i, n = 0;

	for (i = 0; i < acl->naces; i++)
		if (!nfs4_acl_who_is_extended(acl->aces[i].whotype))
			acl->aces[n++] = acl->aces[i];
	acl->naces = n;
}
EXPORT_SYMBOL(nfs4_acl_hide_extended);

/* Whether two entries are the same, the INHERITED flag aside (RFC 8881
 * 6.2.1.4.1: the acl attribute does not carry it). */
static bool nfs4_ace_same(const struct nfs4_ace *a, const struct nfs4_ace *b)
{
	if (a->type != b->type || a->access_mask != b->access_mask ||
	    ((a->flag ^ b->flag) & ~NFS4_ACE_INHERITED_ACE) ||
	    a->whotype != b->whotype)
		return false;
	switch (a->whotype) {
	case NFS4_ACL_WHO_NAMED:
		if (a->flag & NFS4_ACE_IDENTIFIER_GROUP)
			return gid_eq(a->who_gid, b->who_gid);
		return uid_eq(a->who_uid, b->who_uid);
	case NFS4_ACL_WHO_STRING:
		return a->who_strlen == b->who_strlen &&
		       !memcmp(a->who_str, b->who_str, a->who_strlen);
	}
	return true;
}

/**
 * nfs4_acl_keep_extended - put back what the writer was not shown
 * @stored: the whole ACL the inode has now
 * @acl: the ACL to set, which came by a type that hides them
 * @nfs: the writer is an NFS client that does not know the principals
 *
 * Without @nfs an entry of an extended principal stays behind as many of
 * the other entries as it was behind in @stored, or at the end if @acl has
 * fewer: by count and not by content, so nothing is inferred from what the
 * caller changed.  That is what a local caller of the old types gets.
 *
 * With @nfs an entry of an extended principal that stood before all the others in
 * @stored goes before all of @acl, and one that stood after all of them
 * goes after all of @acl.  Either way it is evaluated against the others
 * as it was.  One that stood between them has no such place: what @acl
 * changed decides where it would land, so where it is an ALLOW or DENY
 * that grants or denies anything, @acl is refused unless it is what the
 * writer was shown.  Written back as read, @stored is set again.
 *
 * Either way, written back as read, @stored is set again.
 *
 * Return: the ACL to store, from kmalloc(), ERR_PTR(-EACCES) for the
 * refusal, or ERR_PTR(-ENOMEM).  A who_str in it is the one in @acl.
 */
struct nfs4_acl *nfs4_acl_keep_extended(const struct nfs4_acl *stored,
					const struct nfs4_acl *acl, bool nfs)
{
	u32 i, j = 0, n = 0, shown = 0, seen = 0, ext = 0;
	bool same, mid = false;
	struct nfs4_acl *new;

	for (i = 0; i < stored->naces; i++)
		if (nfs4_acl_who_is_extended(stored->aces[i].whotype))
			ext++;
	shown = stored->naces - ext;
	same = acl->naces == shown;
	for (i = 0; i < stored->naces; i++) {
		const struct nfs4_ace *e = &stored->aces[i];

		if (!nfs4_acl_who_is_extended(e->whotype)) {
			if (same && !nfs4_ace_same(e, &acl->aces[seen]))
				same = false;
			seen++;
			continue;
		}
		if (seen != 0 && seen != shown &&
		    e->type <= NFS4_ACE_ACCESS_DENIED_ACE_TYPE && e->access_mask)
			mid = true;
	}
	if (nfs && mid && !same)
		return ERR_PTR(-EACCES);

	new = kmalloc(struct_size(new, aces, size_add(acl->naces, ext)),
		      GFP_KERNEL);
	if (!new)
		return ERR_PTR(-ENOMEM);
	new->flag = acl->flag;
	seen = 0;
	for (i = 0; i < stored->naces; i++) {
		const struct nfs4_ace *e = &stored->aces[i];

		if (!nfs4_acl_who_is_extended(e->whotype)) {
			seen++;
			if (j < acl->naces)
				new->aces[n++] = acl->aces[j++];
			continue;
		}
		/* After all of the others: after all of @acl, below. */
		if (nfs && seen == shown && shown != 0)
			continue;
		new->aces[n++] = *e;
	}
	while (j < acl->naces)
		new->aces[n++] = acl->aces[j++];
	for (i = 0, seen = 0; i < stored->naces; i++) {
		if (!nfs4_acl_who_is_extended(stored->aces[i].whotype))
			seen++;
		else if (nfs && seen == shown && shown != 0)
			new->aces[n++] = stored->aces[i];
	}
	new->naces = n;
	return new;
}
EXPORT_SYMBOL(nfs4_acl_keep_extended);

#ifdef CONFIG_SYSCTL
static const struct ctl_table nfs4_acl_sysctls[] = {
	{
		.procname	= "nfs4_acl_legacy_extended",
		.data		= &sysctl_nfs4_acl_legacy_extended,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_ONE,
	},
};

static int __init init_fs_nfs4_acl_sysctls(void)
{
	register_sysctl_init("fs", nfs4_acl_sysctls);
	return 0;
}
fs_initcall(init_fs_nfs4_acl_sysctls);
#endif /* CONFIG_SYSCTL */
#endif /* CONFIG_FS_NFS4_ACL_OWNER_RIGHTS */
