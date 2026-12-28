# Volumes made by Windows: streams that are compressed or sparse, files with many segments, links.
#   pwsh mk.ps1 <outdir> <which>...
param([string]$Out, [string[]]$Which = @('compressed', 'sparse', 'spread-compressed', 'files', 'segments', 'links'))
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.IO; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class St {
	[DllImport("kernel32.dll", SetLastError = true)]
	static extern bool DeviceIoControl(SafeFileHandle h, uint c, byte[] i, int il, byte[] o, int ol, out int r, IntPtr v);
	public static void Ctl(FileStream f, uint c, byte[] i) {
		int r; if (!DeviceIoControl(f.SafeFileHandle, c, i, i.Length, null, 0, out r, IntPtr.Zero)) throw new Win32Exception();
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
