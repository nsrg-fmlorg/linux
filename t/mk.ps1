# Volumes made by Windows: streams that are compressed or sparse, files with many segments, links.
#   pwsh mk.ps1 <outdir> <which>...
param([string]$Out, [string[]]$Which = @('compressed', 'sparse', 'spread-compressed', 'files', 'segments', 'links'))
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Text; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class St {
	[DllImport("kernel32.dll", SetLastError = true)]
	static extern bool DeviceIoControl(SafeFileHandle h, uint c, byte[] i, int il, byte[] o, int ol, out int r, IntPtr v);
	public static void Ctl(FileStream f, uint c, byte[] i) {
		int r; if (!DeviceIoControl(f.SafeFileHandle, c, i, i.Length, null, 0, out r, IntPtr.Zero)) throw new Win32Exception();
	}
	[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
	static extern SafeFileHandle CreateFile(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
	[DllImport("ntdll.dll")]
	static extern int RtlAdjustPrivilege(int p, bool on, bool thread, out bool was);
	// A reparse point with the two names as given (MS-FSCC 2.1.2.4 symbolic link, 2.1.2.5 mount point).
	public static void Rp(string path, bool dir, uint tag, string sub, string print, uint flags) {
		bool was; RtlAdjustPrivilege(35, true, false, out was);	// SeCreateSymbolicLinkPrivilege
		if (dir) Directory.CreateDirectory(path); else File.WriteAllBytes(path, new byte[0]);
		byte[] s = Encoding.Unicode.GetBytes(sub), p = Encoding.Unicode.GetBytes(print);
		bool sym = tag == 0xA000000C; int h = sym ? 12 : 8, z = sym ? 0 : 2;
		var b = new byte[8 + h + s.Length + z + p.Length + z];
		BitConverter.GetBytes(tag).CopyTo(b, 0); BitConverter.GetBytes((ushort)(b.Length - 8)).CopyTo(b, 4);
		BitConverter.GetBytes((ushort)s.Length).CopyTo(b, 10); BitConverter.GetBytes((ushort)(s.Length + z)).CopyTo(b, 12); BitConverter.GetBytes((ushort)p.Length).CopyTo(b, 14);
		if (sym) BitConverter.GetBytes(flags).CopyTo(b, 16);
		s.CopyTo(b, 8 + h); p.CopyTo(b, 8 + h + s.Length + z);
		using (var f = CreateFile(path, 0x40000000, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
			if (f.IsInvalid) throw new Win32Exception();
			int r; if (!DeviceIoControl(f, 0x900A4, b, b.Length, null, 0, out r, IntPtr.Zero)) throw new Win32Exception();	// FSCTL_SET_REPARSE_POINT
		}
	}
	public static FileStream Open(string p) { return new FileStream(p, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite, 1); }
	public static byte[] Data(int seed, int n) {	// 48 KiB of every 64 are text, the rest random
		var b = new byte[n]; new Random(seed).NextBytes(b);
		for (int k = 0; k < n; k++) if ((k & 0xffff) < 0xc000) b[k] = (byte)(97 + (k / 7 + seed) % 23);
		return b;
	}
}
'@
$COMPRESS = [uint32]0x9C040; $SPARSE = [uint32]0x900C4	# FSCTL_SET_COMPRESSION, FSCTL_SET_SPARSE (winioctl.h)
$Out = (New-Item -ItemType Directory -Force $Out).FullName
foreach ($n in $Which) {
	$v = "$Out\win-$n.vhd"
	$mb = if ($n -eq 'segments') { 256 } else { 96 }
	"create vdisk file=""$v"" maximum=$mb type=fixed`nselect vdisk file=""$v""`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=T`nassign letter=T" | Set-Content dp.txt
	diskpart /s dp.txt | Select-Object -Last 3
	if ($n -eq 'links') {	# symbolic links and junctions to a directory and a file, two of each
		New-Item -ItemType Directory T:\src\target_dir, T:\links | Out-Null
		[IO.File]::WriteAllText('T:\src\small', 'small file'); [IO.File]::WriteAllText('T:\src\target_dir\inside', 'inside target_dir')
		foreach ($s in '', '2') {
			cmd /c "mklink /D T:\links\dsym$s T:\src\target_dir"; cmd /c "mklink T:\links\fsym$s T:\src\small"
			cmd /c "mklink /D T:\links\rdsym$s ..\src\target_dir"; cmd /c "mklink T:\links\rfsym$s ..\src\small"
			New-Item -ItemType Junction -Path "T:\links\junc$s" -Target T:\src\target_dir | Out-Null
			cmd /c "mklink /J T:\links\mjunc$s T:\src\target_dir"
		}
		New-Item -ItemType SymbolicLink -Path T:\links\psym -Target T:\src\target_dir | Out-Null
		foreach ($l in Get-ChildItem -Force T:\links) { "$($l.Name): $($l.Attributes), $($l.LinkType) -> $($l.Target)"; fsutil reparsepoint query $l.FullName | Select-Object -First 14 }
		chkdsk T: | Select-String 'no problems|error|corrupt'
		"select vdisk file=""$v""`ndetach vdisk" | Set-Content dp.txt
		diskpart /s dp.txt | Select-Object -Last 2
		continue
	}
	if ($n -eq 'nt') {	# links whose print name is empty or has a prefix: Windows itself writes the first kind for a volume mount point
		New-Item -ItemType Directory T:\src\target_dir, T:\nt | Out-Null
		[IO.File]::WriteAllText('T:\src\small', 'small file'); [IO.File]::WriteAllText('T:\src\target_dir\inside', 'inside target_dir')
		$SYM = [uint32]2684354572; $MP = [uint32]2684354563	# IO_REPARSE_TAG_SYMLINK 0xA000000C, IO_REPARSE_TAG_MOUNT_POINT 0xA0000003 (MS-FSCC 2.1.2.1)
		$g = ((mountvol C:\ /L) | Where-Object { $_ -match 'Volume' } | Select-Object -First 1).Trim()
		New-Item -ItemType Directory T:\nt\vmp | Out-Null; mountvol T:\nt\vmp $g; "mountvol to ${g}: $LASTEXITCODE"
		$made = @(
			@('sym-abs-noprint', $true, $SYM, '\??\T:\src\target_dir', '', 0),
			@('sym-unc-noprint', $true, $SYM, '\??\UNC\server\share\dir', '', 0),
			@('sym-rel-noprint', $false, $SYM, '..\src\small', '', 1),
			@('junc-guid-noprint', $true, $MP, ('\??\' + $g.Substring(4)), '', 0),
			@('junc-abs-noprint', $true, $MP, '\??\T:\src\target_dir', '', 0)
		)
		foreach ($m in $made) { try { [St]::Rp("T:\nt\$($m[0])", $m[1], $m[2], $m[3], $m[4], $m[5]) } catch { "Rp $($m[0]): $_" } }
		cmd /c 'mklink /D T:\nt\sym-unc \\server\share\dir'; cmd /c 'mklink /D T:\nt\sym-long \\?\T:\src\target_dir'; cmd /c 'mklink /D T:\nt\sym-abs T:\src\target_dir'
		foreach ($l in Get-ChildItem -Force T:\nt) { "$($l.Name): $($l.Attributes)"; fsutil reparsepoint query $l.FullName | Select-Object -First 14 }
		chkdsk T: | Select-String 'no problems|error|corrupt'
		"select vdisk file=""$v""`ndetach vdisk" | Set-Content dp.txt
		diskpart /s dp.txt | Select-Object -Last 2
		continue
	}
	if ($n -eq 'files') {
		$s = [St]::Open('T:\f'); [St]::Ctl($s, $SPARSE, [byte[]]@(1)); $s.SetLength(32MB); $s.Close()
		fsutil file queryextents T:\f | Select-Object -First 6
		"select vdisk file=""$v""`ndetach vdisk" | Set-Content dp.txt
		diskpart /s dp.txt | Select-Object -Last 2
		continue
	}
	if ($n -eq 'segments') {	# each cluster or frame lies next to one of another file
		$x = [IO.File]::Create('T:\other', 1); $h = @{}
		foreach ($k in 'frag', 'holes', 'comp') { $h[$k] = [St]::Open("T:\$k") }
		[St]::Ctl($h['holes'], $SPARSE, [byte[]]@(1)); [St]::Ctl($h['comp'], $COMPRESS, [byte[]]@(1, 0))
		for ($i = 0; $i -lt 900; $i++) {
			$b = [St]::Data($i, 4096); $h['frag'].Write($b, 0, 4096); $h['frag'].Flush($true); $x.Write($b, 0, 4096); $x.Flush($true)
			$h['holes'].Position = $i * 131072; $h['holes'].Write($b, 0, 4096); $h['holes'].Flush($true); $x.Write($b, 0, 4096); $x.Flush($true)
			if ($i -lt 500) { $b = [St]::Data($i, 65536); $h['comp'].Write($b, 0, 65536); $h['comp'].Flush($true); $x.Write($b, 0, 4096); $x.Flush($true) }
		}
		# leave only pieces of 64 KiB for a file that is not sparse
		$z = [St]::Open('T:\filler'); [St]::Ctl($z, $SPARSE, [byte[]]@(1)); $l = [long](([IO.DriveInfo]'T').AvailableFreeSpace / 131072 - 40) * 131072
		$b = New-Object byte[] 131072; for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = 1 }
		for ($o = 0; $o -lt $l; $o += 131072) { $z.Write($b, 0, 131072) }
		$z.Flush($true); $t = [IO.File]::Create('T:\rest', 1); try { while ($true) { $t.Write($b, 0, 65536); $t.Flush($true) } } catch { }; $t.Close()
		for ($o = 0; $o -lt $l; $o += 131072) { [St]::Ctl($z, [uint32]0x980C8, [BitConverter]::GetBytes([long]$o) + [BitConverter]::GetBytes([long]($o + 65536))) }	# FSCTL_SET_ZERO_DATA
		$z.Close(); $t = [St]::Open('T:\pieces'); for ($i = 0; $i -lt 400; $i++) { $b = [St]::Data($i, 131072); $t.Write($b, 0, 131072) }; $t.Close()
		(fsutil file queryextents T:\pieces | Measure-Object -Line).Lines
		$h.Values | ForEach-Object { $_.Close() }; $x.Close()
		chkdsk T: | Select-String 'no problems|error|corrupt'
		"select vdisk file=""$v""`ndetach vdisk" | Set-Content dp.txt
		diskpart /s dp.txt | Select-Object -Last 2
		continue
	}
	[IO.File]::WriteAllText('T:\f', 'base')
	$s = [St]::Open('T:\f:s')
	if ($n -eq 'sparse') { [St]::Ctl($s, $SPARSE, [byte[]]@(1)) } else { [St]::Ctl($s, $COMPRESS, [byte[]]@(1, 0)) }
	if ($n -eq 'spread-compressed') {
		$t = [St]::Open('T:\f:t'); [St]::Ctl($t, $COMPRESS, [byte[]]@(1, 0))
		for ($i = 0; $i -lt 400; $i++) {
			$b = [St]::Data($i, 65536); $s.Write($b, 0, 65536); $s.Flush($true); $t.Write($b, 0, 65536); $t.Flush($true)
		}
		$t.Close()
	} elseif ($n -eq 'sparse') {
		for ($i = 0; $i -lt 20; $i++) { $b = [St]::Data($i, 9000); $s.Position = $i * 131072; $s.Write($b, 0, 9000) }
	} else { $b = [St]::Data(1, 1048576); $s.Write($b, 0, $b.Length) }
	$s.Close()
	fsutil file queryextents T:\f:s | Select-Object -First 6
	chkdsk T: | Select-String 'no problems|error|corrupt'
	"select vdisk file=""$v""`ndetach vdisk" | Set-Content dp.txt
	diskpart /s dp.txt | Select-Object -Last 2
}
exit 0
