// SPDX-License-Identifier: GPL-2.0-only
/*
 * NFSv4 ACLs of a client mount, for s_nfs4_acl_op.
 *
 * The system.nfs4_acl xattrs pass the server's XDR through unparsed.  nfsd
 * maps ids for its own clients, so it gets a struct nfs4_acl instead.
 */

#include <linux/cred.h>
#include <linux/highuid.h>
#include <linux/nfs4_acl.h>
#include <linux/nfs_fs.h>
#include <linux/sunrpc/clnt.h>
#include <linux/xattr.h>

#include "internal.h"
#include "nfs4_fs.h"
#include "nfs4idmap.h"
#include "nfs4trace.h"

/* RFC 8881 6.2.1.5; the others are kept as strings, see nfs4_acl_map_name(). */
static const char * const nfs4_acl_special_who[] = {
	[NFS4_ACL_WHO_OWNER]	= "OWNER@",
	[NFS4_ACL_WHO_GROUP]	= "GROUP@",
	[NFS4_ACL_WHO_EVERYONE]	= "EVERYONE@",
};

/* The namespace that the idmapper makes ids in. */
static struct user_namespace *nfs4_acl_userns(const struct nfs_server *server)
{
	return server->nfs_client->cl_rpcclient->cl_cred->user_ns;
}

static bool nfs4_acl_map_special(struct nfs4_ace *ace, const char *who, u32 len)
{
	int i;

	for (i = NFS4_ACL_WHO_OWNER; i <= NFS4_ACL_WHO_EVERYONE; i++) {
		if (len != strlen(nfs4_acl_special_who[i]) ||
		    memcmp(who, nfs4_acl_special_who[i], len))
			continue;
		ace->whotype = i;
		/* RFC 8881 6.2.1.5: not a group, whatever the flag says. */
		ace->flag &= ~NFS4_ACE_IDENTIFIER_GROUP;
		return true;
	}
	return false;
}

/*
 * nfsidmap answers an unknown name with nobody, which is not who the ACL
 * names, so nobody counts as no mapping.  A name that ends in "@" is a special
 * identifier, which has no id to look for.
 */
static bool nfs4_acl_map_name(const struct nfs_server *server,
			      struct nfs4_ace *ace, const char *who, u32 len)
{
	struct user_namespace *ns = nfs4_acl_userns(server);

	if (who[len - 1] == '@')
		return false;
	ace->whotype = NFS4_ACL_WHO_NAMED;
	if (ace->flag & NFS4_ACE_IDENTIFIER_GROUP)
		return !nfs_map_group_to_gid(server, who, len, &ace->who_gid) &&
		       from_kgid(ns, ace->who_gid) != overflowgid;
	return !nfs_map_name_to_uid(server, who, len, &ace->who_uid) &&
	       from_kuid(ns, ace->who_uid) != overflowuid;
}

/* Copies to @strs, and advances it past, a name that has no local id. */
static const __be32 *nfs4_acl_decode_ace(const struct nfs_server *server,
					 const __be32 *p, const __be32 *end,
					 struct nfs4_ace *ace, char **strs)
{
	const char *who;
	u32 len;

	if (end - p < 4)
		return NULL;
	ace->type = be32_to_cpup(p++);
	ace->flag = be32_to_cpup(p++);
	ace->access_mask = be32_to_cpup(p++);
	len = be32_to_cpup(p++);
	if (len == 0 || len > (end - p) * XDR_UNIT)
		return NULL;
	who = (const char *)p;

	if (!nfs4_acl_map_special(ace, who, len) &&
	    !nfs4_acl_map_name(server, ace, who, len)) {
		ace->whotype = NFS4_ACL_WHO_STRING;
		ace->who_str = memcpy(*strs, who, len);
		ace->who_strlen = len;
		*strs += len;
	}
	return p + XDR_QUADLEN(len);
}

static struct nfs4_acl *nfs4_acl_decode(const struct nfs_server *server,
					const void *buf, size_t buflen,
					enum nfs4_acl_type type)
{
	const __be32 *p = buf, *end = p + buflen / XDR_UNIT;
	u32 i, naces, flag = 0;
	struct nfs4_acl *acl;
	char *strs;

	/* struct nfsacl41, RFC 8881 6.4.3.2, begins with a flag word. */
	if (buflen % XDR_UNIT || end - p < (type == NFS4ACL_ACL ? 1 : 2))
		return ERR_PTR(-EIO);
	if (type != NFS4ACL_ACL)
		flag = be32_to_cpup(p++);
	naces = be32_to_cpup(p++);
	/* An ACE is at least five words. */
	if (naces > (end - p) / 5)
		return ERR_PTR(-EIO);

	/* The names kept follow the array.  Together they fit in @buflen. */
	acl = kvmalloc(struct_size(acl, aces, naces) + buflen, GFP_KERNEL);
	if (!acl)
		return ERR_PTR(-ENOMEM);
	acl->flag = flag;
	acl->naces = naces;
	strs = (char *)&acl->aces[naces];
	for (i = 0; i < naces && p; i++)
		p = nfs4_acl_decode_ace(server, p, end, &acl->aces[i], &strs);
	if (p != end) {
		kvfree(acl);
		return ERR_PTR(-EIO);
	}
	return acl;
}

/*
 * Points @who at the name to send for @ace, which may be in @name.
 * Returns its length or a negative errno, or -EOVERFLOW for an id that has no
 * name to send.
 */
static int nfs4_acl_who(const struct nfs_server *server,
			const struct nfs4_ace *ace, char *name, size_t namelen,
			const char **who)
{
	struct user_namespace *ns = nfs4_acl_userns(server);

	switch (ace->whotype) {
	case NFS4_ACL_WHO_NAMED:
		*who = name;
		/* The idmapper would send an id it cannot map as nobody. */
		if (ace->flag & NFS4_ACE_IDENTIFIER_GROUP) {
			if (!kgid_has_mapping(ns, ace->who_gid))
				return -EOVERFLOW;
			return nfs_map_gid_to_group(server, ace->who_gid, name,
						    namelen);
		}
		if (!kuid_has_mapping(ns, ace->who_uid))
			return -EOVERFLOW;
		return nfs_map_uid_to_name(server, ace->who_uid, name, namelen);
	case NFS4_ACL_WHO_STRING:
		*who = ace->who_str;
		return ace->who_strlen;
	default:
		*who = nfs4_acl_special_who[ace->whotype];
		return strlen(*who);
	}
}

static ssize_t nfs4_acl_encode(const struct nfs_server *server,
			       const struct nfs4_acl *acl,
			       enum nfs4_acl_type type, void *buf, size_t buflen)
{
	__be32 *p = buf, *end = p + buflen / XDR_UNIT;
	const struct nfs4_ace *ace;
	char name[IDMAP_NAMESZ];
	const char *who;
	int len;

	if (type != NFS4ACL_ACL)
		*p++ = cpu_to_be32(acl->flag);
	*p++ = cpu_to_be32(acl->naces);
	for (ace = acl->aces; ace < acl->aces + acl->naces; ace++) {
		len = nfs4_acl_who(server, ace, name, sizeof(name), &who);
		if (len < 0)
			return len;
		if (end - p < 4 + XDR_QUADLEN(len))
			return -E2BIG;
		*p++ = cpu_to_be32(ace->type);
		*p++ = cpu_to_be32(ace->flag);
		*p++ = cpu_to_be32(ace->access_mask);
		p = xdr_encode_opaque(p, who, len);
	}
	return (void *)p - buf;
}

static bool nfs4_acl_has_string(const struct nfs4_acl *acl)
{
	u32 i;

	for (i = 0; i < acl->naces; i++)
		if (acl->aces[i].whotype == NFS4_ACL_WHO_STRING)
			return true;
	return false;
}

static bool nfs4_sb_supports_acl(const struct super_block *sb,
				 enum nfs4_acl_type type)
{
	return nfs4_server_supports_acls(NFS_SB(sb), type);
}

static u32 nfs4_sb_aclsupport(const struct super_block *sb)
{
	return NFS_SB(sb)->acl_bitmask;
}

/*
 * The ACL cache is one per inode and does not record who read it, and nfsd
 * reads on behalf of many users.  So ask the server each time, and do not
 * fill the cache.
 */
static struct nfs4_acl *nfs4_get_acl(struct dentry *dentry,
				     enum nfs4_acl_type type)
{
	struct inode *inode = d_inode(dentry);
	struct nfs4_acl *acl;
	ssize_t len;
	void *buf;

	/* A referral has no filehandle to ask about. */
	if (NFS_FH(inode)->size == 0)
		return ERR_PTR(-EOPNOTSUPP);
	/* The limit on an ACL is the one that the xattrs have. */
	buf = kvmalloc(XATTR_SIZE_MAX, GFP_KERNEL);
	if (!buf)
		return ERR_PTR(-ENOMEM);
	len = nfs4_get_acl_uncached(inode, buf, XATTR_SIZE_MAX, type, false);
	if (len == -ERANGE)
		len = -ESERVERFAULT;
	acl = len < 0 ? ERR_PTR(len) :
			nfs4_acl_decode(NFS_SERVER(inode), buf, len, type);
	kvfree(buf);
	return acl;
}

/*
 * A server that refuses a numeric id turns the idmapper back on, in
 * nfs4_handle_exception(), so each attempt encodes the ids again.  A name
 * kept as a string is a remote user's, and its refusal must not change how
 * the mount sends ids.
 */
static int nfs4_set_acl(struct dentry *dentry, enum nfs4_acl_type type,
			const struct nfs4_acl *acl)
{
	struct inode *inode = d_inode(dentry);
	struct nfs_server *server = NFS_SERVER(inode);
	bool has_string = nfs4_acl_has_string(acl);
	struct nfs4_exception exception = { };
	ssize_t len;
	void *buf;
	int err;

	if (NFS_FH(inode)->size == 0)
		return -EOPNOTSUPP;
	buf = kvmalloc(XATTR_SIZE_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	do {
		len = nfs4_acl_encode(server, acl, type, buf, XATTR_SIZE_MAX);
		if (len < 0) {
			err = len;
			break;
		}
		err = __nfs4_proc_set_acl(inode, buf, len, type);
		trace_nfs4_set_acl(inode, err);
		if ((err == -NFS4ERR_BADOWNER || err == -NFS4ERR_BADNAME) &&
		    (has_string || !(server->caps & NFS_CAP_UIDGID_NOMAP))) {
			err = -EOVERFLOW;
			break;
		}
		err = nfs4_handle_exception(server, err, &exception);
	} while (exception.retry);
	kvfree(buf);
	return err;
}

const struct nfs4_acl_operations nfs4_acl_ops = {
	.supports	= nfs4_sb_supports_acl,
	.aclsupport	= nfs4_sb_aclsupport,
	.get_acl	= nfs4_get_acl,
	.set_acl	= nfs4_set_acl,
};
