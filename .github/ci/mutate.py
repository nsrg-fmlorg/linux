# mutate.py N: break the SID code in one way, to see that the tests notice.
import sys
A, S = 'fs/nfs4_acl.c', 'fs/nfs4_sid.c'
M = {
 'skipdeny': (A, "			return ace->type == NFS4_ACE_ACCESS_DENIED_ACE_TYPE;\n	}\n", "			return false;\n	}\n"),
 'anyuid': (S, "	if (!list || !uid_eq(list->uid, current_fsuid()))", "	if (!list)"),
 'complete': (S, "	return list->complete ? NFS4_SID_NO : NFS4_SID_UNKNOWN;", "	return NFS4_SID_NO;"),
 'mapping': (A, "ace->whotype == NFS4_ACL_WHO_NAMED && !ace->sid &&", "ace->whotype == NFS4_ACL_WHO_NAMED &&"),
 'owner': (A, "			    ace->access_mask & owner)", "			    false)"),
 'idfirst': (A, "		case NFS4_SID_NO:\n			return false;\n", "		case NFS4_SID_NO:\n"),
}
f, a, b = M[sys.argv[1]]
s = open(f).read()
assert a in s
open(f, 'w').write(s.replace(a, b))
