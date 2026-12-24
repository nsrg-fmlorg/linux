# Put the raw volumes into disks with 4096 byte sectors and chkdsk them.
#   pwsh chk4.ps1 <indir>
param([string]$In)
$ErrorActionPreference = 'Stop'
. $PSScriptRoot/vd.ps1
function Say($s) { "$(Get-Date -Format T) $s" | Tee-Object -FilePath chk4.log -Append }
$i = 0
foreach ($r in Get-ChildItem -LiteralPath (Resolve-Path $In).Path -Filter back-4kn*.raw -Recurse) {
	Say "== $($r.BaseName)"; $i++; $f = "$PWD\c$i.vhdx"; New-Vol $f | Out-Null
	$o = (Get-DiskImage -ImagePath $f | Get-Disk | Get-Partition | Select-Object -Last 1).Offset
	Dismount-DiskImage -ImagePath $f | Out-Null
	Say "$(python -I $PSScriptRoot/vhdx.py $f $o $r.FullName 2>&1)"
	Mount-DiskImage -ImagePath $f | Out-Null; Start-Sleep 3
	$l = "$((Get-DiskImage -ImagePath $f | Get-Disk | Get-Partition | Select-Object -Last 1).DriveLetter):"
	Say "mounted at $l"
	foreach ($a in $l, "$l /f /x") {
		$p = Start-Process chkdsk.exe -ArgumentList $a -NoNewWindow -PassThru -RedirectStandardOutput "o$i.txt" -RedirectStandardInput (New-Item -Force "none.txt").FullName
		$h = $p.Handle
		if (!$p.WaitForExit(60000)) { $p.Kill(); Say "chkdsk ${a}: no end after 60 s" } else { Say "chkdsk ${a}: exit $($p.ExitCode)" }
		$t = Get-Content "o$i.txt" | ForEach-Object { "$_".Trim() }
		Say "  no problems: $(($t -join "`n") -match 'found no problems')"
		if ($p.ExitCode) { $t | Where-Object { $_ -and $_ -notmatch 'percent|Progress|Stage|duration|seconds' } | Select-Object -Unique -First 14 | ForEach-Object { Say "    $_" } }
	}
	Dismount-DiskImage -ImagePath $f | Out-Null; Remove-Item $f
}
exit 0
