/* SPDX-License-Identifier: GPL-2.0 */
/*
 * An NFSv4 ACL as the VFS sees it.  Filesystems include this without what
 * linux/nfs4.h brings in for the protocol.
 */
#ifndef _LINUX_NFS4_ACL_H
#define _LINUX_NFS4_ACL_H

#include <linux/kconfig.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uidgid.h>

enum nfs4_acl_whotype {
	NFS4_ACL_WHO_NAMED = 0,
	NFS4_ACL_WHO_OWNER,
	NFS4_ACL_WHO_GROUP,
	NFS4_ACL_WHO_EVERYONE,
	NFS4_ACL_WHO_STRING,	/* a principal with no local id */
	NFS4_ACL_WHO_OWNER_RIGHTS,
};

/*
 * draft-ietf-nfsv4-acls-update-06 8.4.3: OWNER_RIGHTS@ matches as OWNER@
 * does, and its presence cancels the rights the owner holds without any
 * ACE, leaving those an ACE grants.  Where the server has no ACL_Choice
 * attribute these are ACE4_READ_ACL and ACE4_WRITE_ACL.
 */
#define NFS4_ACL_OWNER_RIGHTS_NAME	"OWNER_RIGHTS@"

static inline bool nfs4_acl_who_is_owner_rights(const char *who, u32 len)
{
	return IS_ENABLED(CONFIG_FS_NFS4_ACL_OWNER_RIGHTS) &&
	       len == sizeof(NFS4_ACL_OWNER_RIGHTS_NAME) - 1 &&
	       !memcmp(who, NFS4_ACL_OWNER_RIGHTS_NAME, len);
}

/*
 * The special identifiers of RFC 8881 6.2.1.5 are all a client of that
 * protocol knows.  Any other, of which draft-ietf-nfsv4-acls-update-06 8.4.3
 * has OWNER_RIGHTS@, is an extended principal here.
 */
static inline bool nfs4_acl_who_is_extended(int whotype)
{
	return whotype == NFS4_ACL_WHO_OWNER_RIGHTS;
}

/*
 * NFS4ACL_XDACL is the dacl with the ACEs of extended principals in it.  It
 * is no attribute of RFC 8881: whoever asks for it by this type knows those
 * principals, and whoever uses the others may not.
 */
enum nfs4_acl_type {
	NFS4ACL_NONE = 0,
	NFS4ACL_ACL,
	NFS4ACL_DACL,
	NFS4ACL_SACL,
	NFS4ACL_XDACL,
};

/* RFC 8881 6.4.3.2: the flag of a dacl or sacl */
#define NFS4_ACL_AUTO_INHERIT	0x00000001
#define NFS4_ACL_PROTECTED	0x00000002
#define NFS4_ACL_DEFAULTED	0x00000004
#define NFS4_ACL_FLAGS		(NFS4_ACL_AUTO_INHERIT | NFS4_ACL_PROTECTED | \
				 NFS4_ACL_DEFAULTED)

struct nfs4_ace {
	uint32_t	type;
	uint32_t	flag;
	uint32_t	access_mask;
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
	uint32_t	flag;		/* dacl and sacl only */
	uint32_t	naces;
	struct nfs4_ace	aces[];
};

#ifdef CONFIG_FS_NFS4_ACL_OWNER_RIGHTS
bool nfs4_acl_type_hides_extended(enum nfs4_acl_type type);
bool nfs4_acl_has_extended(const struct nfs4_acl *acl);
void nfs4_acl_hide_extended(struct nfs4_acl *acl);
struct nfs4_acl *nfs4_acl_keep_extended(const struct nfs4_acl *stored,
					const struct nfs4_acl *acl);
#else
static inline bool nfs4_acl_type_hides_extended(enum nfs4_acl_type type)
{
	return false;
}

static inline bool nfs4_acl_has_extended(const struct nfs4_acl *acl)
{
	return false;
}
#endif

#endif /* _LINUX_NFS4_ACL_H */
