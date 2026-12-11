/* SPDX-License-Identifier: GPL-2.0 */
/*
 * An NFSv4 ACL as the VFS sees it.  Filesystems include this without what
 * linux/nfs4.h brings in for the protocol.
 */
#ifndef _LINUX_NFS4_ACL_H
#define _LINUX_NFS4_ACL_H

#include <linux/array_size.h>
#include <linux/err.h>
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
	NFS4_ACL_WHO_CREATOR_OWNER,
	NFS4_ACL_WHO_CREATOR_GROUP,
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
 * draft-ietf-nfsv4-acls-update-06 8.4.3 (L8008-8053): CREATOR_OWNER@ and
 * CREATOR_GROUP@ stand for whoever creates an object below the directory,
 * and can only be in an inherit-only ACE.
 */
#define NFS4_ACL_CREATOR_OWNER_NAME	"CREATOR_OWNER@"
#define NFS4_ACL_CREATOR_GROUP_NAME	"CREATOR_GROUP@"

/* The name of an extended principal, or NULL for any other whotype. */
static inline const char *nfs4_acl_extended_name(int whotype)
{
	if (!IS_ENABLED(CONFIG_FS_NFS4_ACL_OWNER_RIGHTS))
		return NULL;
	switch (whotype) {
	case NFS4_ACL_WHO_OWNER_RIGHTS:
		return NFS4_ACL_OWNER_RIGHTS_NAME;
	case NFS4_ACL_WHO_CREATOR_OWNER:
		return NFS4_ACL_CREATOR_OWNER_NAME;
	case NFS4_ACL_WHO_CREATOR_GROUP:
		return NFS4_ACL_CREATOR_GROUP_NAME;
	}
	return NULL;
}

/* The whotype of an extended principal's name, or NFS4_ACL_WHO_NAMED. */
static inline int nfs4_acl_extended_whotype(const char *who, u32 len)
{
	static const int types[] = {
		NFS4_ACL_WHO_OWNER_RIGHTS,
		NFS4_ACL_WHO_CREATOR_OWNER,
		NFS4_ACL_WHO_CREATOR_GROUP,
	};

	for (int i = 0; i < ARRAY_SIZE(types); i++) {
		const char *name = nfs4_acl_extended_name(types[i]);

		if (name && strlen(name) == len && !memcmp(who, name, len))
			return types[i];
	}
	return NFS4_ACL_WHO_NAMED;
}

/*
 * The special identifiers of RFC 8881 6.2.1.5 are all a client of that
 * protocol knows.  Any other, of which draft-ietf-nfsv4-acls-update-06 8.4.3
 * has OWNER_RIGHTS@, CREATOR_OWNER@ and CREATOR_GROUP@, is an extended
 * principal here.
 */
static inline bool nfs4_acl_who_is_extended(int whotype)
{
	return whotype == NFS4_ACL_WHO_OWNER_RIGHTS ||
	       whotype == NFS4_ACL_WHO_CREATOR_OWNER ||
	       whotype == NFS4_ACL_WHO_CREATOR_GROUP;
}

/*
 * NFS4ACL_XDACL is the dacl with the ACEs of extended principals in it, and
 * NFS4ACL_XACL the acl with them.  Whoever asks by these types knows those
 * principals, and whoever uses the others may not.  NFS4ACL_XACL has no
 * xattr name of its own: the server uses it for a client that said it
 * knows them (RFC 8881 18.35.3 has eia_flags for what a client can do).
 */
enum nfs4_acl_type {
	NFS4ACL_NONE = 0,
	NFS4ACL_ACL,
	NFS4ACL_DACL,
	NFS4ACL_SACL,
	NFS4ACL_XDACL,
	NFS4ACL_XACL,
};

/*
 * draft-ietf-nfsv4-acls-update-06 8.3.1 (L4730-4732): mask bits beyond
 * NFS4_ACE_MASK_ALL, which a filesystem that knows them keeps.
 */
#define NFS4_ACE_READ_EXT_ATTRS		0x00200000
#define NFS4_ACE_WRITE_EXT_ATTRS	0x00400000
#define NFS4_ACE_SACL_ACCESS		0x00800000
#define NFS4_ACE_DRAFT_MASK		(NFS4_ACE_READ_EXT_ATTRS | \
					 NFS4_ACE_WRITE_EXT_ATTRS | \
					 NFS4_ACE_SACL_ACCESS)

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

/*
 * What a filesystem tells of its ACLs through the attribute ACL_Choice of
 * draft-ietf-nfsv4-acls-update-06 5.9, which nfsd encodes.  The bits are the
 * ACC4BN_* numbers of 5.9.2 (L2414-2437).
 */
#define ACC4BN_SEPFWX		1
#define ACC4BN_MBCA		7
#define ACC4BN_SMJUST3		8
#define ACC4BN_SMOLD		9
#define ACC4BN_SMFULL		10
#define ACC4BN_AUTHWHO		12
#define ACC4BN_INHFULL		14
#define ACC4BN_RVINV		16
#define ACC4BN_OTHWHO		17
#define ACC4BN_SVTX		18
#define ACC4BN_SVTXOLD		19
#define ACC4BN_CRWHO		20
#define ACC4BN_ORIGHTSWHO	21

/* 12.3 (L9655-9666), with A44_WINPOB read as A4A_WINPOB */
#define A4A_NONE		0
#define A4A_WINPOB		3
#define A4PT_ATEND		0

struct nfs4_acl_masksupp {		/* ace4masksupp, 8.3.15 (L6353) */
	u32	valid;
	u32	separate;
	u32	needed;
};

struct nfs4_acl_lim {			/* as4lim, 12.4 (L9820) */
	u32	guar;			/* ACEs */
	u32	rout;			/* ACEs */
	u32	fetch;			/* XDR words, 0 for none */
};

struct nfs4_acl_choice {
	u32				bits;		/* aca_bits */
	/* ACC4IN_INFMB, an ace4maskinfo (L6358) */
	struct nfs4_acl_masksupp	dir;
	struct nfs4_acl_masksupp	ofo;
	u32				defall;
	u32				defown;
	/* ACC4IN_STOREUA, an acc4storeua (12.2, L9589); left out if 0 */
	u32				storeua_types;
	u32				storeua_flags;
	u32				storeua_mask;
	u32				tsupp;		/* ACC4IN_TSUPP, 8.1.2 */
	u32				winsa_how;	/* ACC4IN_WINSA */
	u32				winsa_pt;
	/* ACC4IN_ASLIM, an acc4_aslim (12.4) without per-type limits */
	struct nfs4_acl_lim		acl;
	struct nfs4_acl_lim		sacl;
	struct nfs4_acl_lim		dacl;
};

#ifdef CONFIG_FS_NFS4_ACL_OWNER_RIGHTS
bool nfs4_acl_type_hides_extended(enum nfs4_acl_type type);
bool nfs4_acl_has_extended(const struct nfs4_acl *acl);
void nfs4_acl_hide_extended(struct nfs4_acl *acl);
struct nfs4_acl *nfs4_acl_keep_extended(const struct nfs4_acl *stored,
					const struct nfs4_acl *acl, bool nfs);
#else
static inline bool nfs4_acl_type_hides_extended(enum nfs4_acl_type type)
{
	return false;
}

static inline bool nfs4_acl_has_extended(const struct nfs4_acl *acl)
{
	return false;
}

/* Not called: nothing hides an extended principal without the option. */
static inline void nfs4_acl_hide_extended(struct nfs4_acl *acl)
{
}

static inline struct nfs4_acl *
nfs4_acl_keep_extended(const struct nfs4_acl *stored,
		       const struct nfs4_acl *acl, bool nfs)
{
	return ERR_PTR(-EOPNOTSUPP);
}
#endif

#endif /* _LINUX_NFS4_ACL_H */
