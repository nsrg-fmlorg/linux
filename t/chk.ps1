# chkdsk the volumes that ntfs3 left: read-only four times, then with /f, which
# locks the volume first.  Only the lines that tell something are printed.
#   pwsh chk.ps1 <indir> [read-only rounds]
param([string]$In, [int]$Rounds = 4)
$ErrorActionPreference = 'Continue'
function Run($a) {
	$o = chkdsk @a 2>&1 | ForEach-Object { "$_".Trim() }; $rc = $LASTEXITCODE
	$t = $o -join "`n"
	$c0 = ([regex]::Matches($t, '\(C0, ""\) from file record segment')).Count
	$at = ([regex]::Matches($t, 'Attribute record \([^)]*\) from file record segment')).Count
	$ea = ([regex]::Matches($t, 'Extended attribute information in file')).Count
	$ix = ([regex]::Matches($t, 'An index entry from index (\S+) of file')).Count
	$np = $t -match 'found no problems'
	"  $($a -join ' '): exit $rc, no problems: $np, bad attributes $at (reparse $c0), bad EA $ea, bad index entries $ix"
	if ($a -contains '/f' -and $f.BaseName -match 'ctl|empty|frame') { $o | Where-Object { $_ -and $_ -notmatch 'percent|Total:|Progress' } | ForEach-Object { "    | $_" } }
	$o | Where-Object { $_ -match 'orphan\.|incorrect|made corrections|Correcting|Deleting|Inserting|cannot|Bitmap|\(80, ' } | Select-Object -Unique -First 8 | ForEach-Object { "    $_" }
}
foreach ($f in Get-ChildItem -LiteralPath (Resolve-Path $In).Path -Filter *.vhd -Recurse) {
	"== $($f.Directory.Name)/$($f.BaseName)"
	Mount-DiskImage -ImagePath $f.FullName | Out-Null
	$part = Get-DiskImage -ImagePath $f.FullName | Get-Disk | Get-Partition | Where-Object Type -ne 'Reserved' | Select-Object -First 1
	if (-not $part.DriveLetter -or $part.DriveLetter -eq [char]0) {
		$part | Add-PartitionAccessPath -AssignDriveLetter
		$part = Get-Partition -DiskNumber $part.DiskNumber -PartitionNumber $part.PartitionNumber
	}
	$d = "$($part.DriveLetter):"
	for ($i = 0; $i -lt $Rounds; $i++) { Run @($d) }
	Run @($d, '/f', '/x')
	Dismount-DiskImage -ImagePath $f.FullName | Out-Null
}
exit 0
