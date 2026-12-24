# VHDX files whose logical sector has 4096 bytes, and raw writes to a volume.
Add-Type -TypeDefinition @'
using System; using System.IO; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class Vd {
	// VIRTUAL_STORAGE_TYPE and CREATE_VIRTUAL_DISK_PARAMETERS, version 2 (virtdisk.h)
	[StructLayout(LayoutKind.Sequential)] struct VST { public uint Dev; public Guid Vendor; }
	[StructLayout(LayoutKind.Explicit, Size = 128)] struct CP {
		[FieldOffset(0)] public int Version; [FieldOffset(8)] public Guid Id; [FieldOffset(24)] public ulong Max;
		[FieldOffset(32)] public uint Block; [FieldOffset(36)] public uint Sector; [FieldOffset(40)] public uint Phys;
	}
	[DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
	static extern int CreateVirtualDisk(ref VST t, string path, uint access, IntPtr sd, uint flags, uint pflags, ref CP p, IntPtr ov, out IntPtr h);
	[DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
	[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
	static extern SafeFileHandle CreateFile(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
	[DllImport("kernel32.dll", SetLastError = true)]
	static extern bool DeviceIoControl(SafeFileHandle h, uint c, IntPtr i, int il, IntPtr o, int ol, out int r, IntPtr v);
	[DllImport("kernel32.dll", SetLastError = true)]
	static extern bool WriteFile(SafeFileHandle h, byte[] b, int n, out int w, IntPtr ov);
	public static void Create(string path, ulong size) {
		var t = new VST { Dev = 3, Vendor = new Guid("EC984AEC-A0F9-47e9-901F-71415A66345B") };
		var p = new CP { Version = 2, Id = Guid.NewGuid(), Max = size, Block = 0, Sector = 4096, Phys = 4096 };
		IntPtr h; int e = CreateVirtualDisk(ref t, path, 0, IntPtr.Zero, 1 /* FULL_PHYSICAL_ALLOCATION */, 0, ref p, IntPtr.Zero, out h);
		if (e != 0) throw new Win32Exception(e); CloseHandle(h);
	}
	[DllImport("kernel32.dll", SetLastError = true)]
	static extern bool ReadFile(SafeFileHandle h, byte[] b, int n, out int r, IntPtr ov);
	public static long Get(string vol, string raw) {
		using (var h = CreateFile(vol, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) using (var f = File.Create(raw)) {
			int r; if (h.IsInvalid) throw new Win32Exception();
			if (!DeviceIoControl(h, 0x90018, IntPtr.Zero, 0, IntPtr.Zero, 0, out r, IntPtr.Zero)) throw new Win32Exception();
			var b = new byte[1 << 20]; long n = 0;
			for (;;) { if (!ReadFile(h, b, b.Length, out r, IntPtr.Zero)) throw new Win32Exception(); if (r == 0) return n; f.Write(b, 0, r); n += r; }
		}
	}
	public static long Put(string vol, string raw) {	// FSCTL_LOCK_VOLUME, FSCTL_DISMOUNT_VOLUME
		using (var h = CreateFile(vol, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
			int r; if (h.IsInvalid) throw new Win32Exception();
			if (!DeviceIoControl(h, 0x90018, IntPtr.Zero, 0, IntPtr.Zero, 0, out r, IntPtr.Zero)) throw new Win32Exception();
			if (!DeviceIoControl(h, 0x90020, IntPtr.Zero, 0, IntPtr.Zero, 0, out r, IntPtr.Zero)) throw new Win32Exception();
			long n = 0; var b = new byte[1 << 20];
			using (var f = File.OpenRead(raw)) for (;;) {
				int k = 0, x; while (k < b.Length && (x = f.Read(b, k, b.Length - k)) > 0) k += x;
				if (k == 0) return n;
				if (!WriteFile(h, b, k, out r, IntPtr.Zero) || r != k) throw new Win32Exception(); n += k;
			}
		}
	}
}
'@
function New-Vol($path, [switch]$Large) {
	if ($path -like "*.vhd") { "create vdisk file=""$path"" maximum=300 type=fixed" | Set-Content dp.txt; diskpart /s dp.txt | Out-Null } else { [Vd]::Create($path, 300MB) }
	Mount-DiskImage -ImagePath $path | Out-Null
	$k = Get-DiskImage -ImagePath $path | Get-Disk
	Initialize-Disk -Number $k.Number -PartitionStyle MBR
	$p = New-Partition -DiskNumber $k.Number -Size 256MB -AssignDriveLetter
	$l = "$($p.DriveLetter):"
	if ($Large) { cmd /c "echo.| format $l /fs:ntfs /q /l /y /v:T" | Out-Null } else { cmd /c "echo.| format $l /fs:ntfs /q /y /v:T" | Out-Null }
	"  $(Split-Path $path -Leaf): logical sector $($k.LogicalSectorSize), partition at $($p.Offset), size $($p.Size), $l" | Write-Host
	$l
}
