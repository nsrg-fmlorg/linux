#!/bin/bash
# Build a small kernel, vmlinux and modules, for each way the client and nfsd
# can be configured.  Linking is the point: it finds a symbol that is missing
# or that built-in code would need from a module.
# configs.sh <label> <nfsd>/<nfs_v4>[/<option>]...
label=$1; shift
rc=0
for c in "$@"; do
	IFS=/ read -r d f o <<< "$c"
	fs=y
	[ "$d$f" = mm ] && fs=m
	cat > "$RUNNER_TEMP/frag" <<K
CONFIG_64BIT=y
CONFIG_MODULES=y
CONFIG_MODULE_UNLOAD=y
CONFIG_NET=y
CONFIG_INET=y
CONFIG_UNIX=y
CONFIG_MULTIUSER=y
CONFIG_PROC_FS=y
CONFIG_SYSFS=y
CONFIG_SYSCTL=y
CONFIG_FILE_LOCKING=y
CONFIG_INOTIFY_USER=y
CONFIG_KEYS=y
CONFIG_CRYPTO=y
CONFIG_TMPFS=y
CONFIG_NETWORK_FILESYSTEMS=y
CONFIG_NFS_FS=$fs
CONFIG_NFS_V4=$f
CONFIG_NFS_V4_2=y
CONFIG_NFSD=$d
CONFIG_NFSD_V4=y
K
	[ -z "$o" ] || echo "$o" | tr / '\n' >> "$RUNNER_TEMP/frag"
	KCONFIG_ALLCONFIG="$RUNNER_TEMP/frag" make -s CC='ccache gcc' allnoconfig
	got=$(grep -E '^CONFIG_(NFSD|NFSD_V4|NFS_FS|NFS_V4|FS_NFS4_ACL)=' .config | sed 's/CONFIG_//' | tr '\n' ' ')
	# What was asked for, or the build says nothing.
	for w in NFSD=$d NFS_V4=$f; do
		case $w in
		*=n) grep -q "^CONFIG_${w%=n}=" .config ;;
		*) ! grep -qx "CONFIG_$w" .config ;;
		esac && { echo "BROKEN: $label $c: not $w: $got"; rc=1; continue 2; }
	done
	if make CC='ccache gcc' -s -j$(nproc) vmlinux modules > "$RUNNER_TEMP/b.log" 2>&1 &&
	   ! grep -E 'warning:|WARNING: modpost' "$RUNNER_TEMP/b.log"; then
		echo "BUILT: $label $c: $got"
	else
		grep -E 'error|undefined|warning|WARNING' "$RUNNER_TEMP/b.log" | head -20
		echo "BROKEN: $label $c: $got"; rc=1
	fi
done
exit $rc
