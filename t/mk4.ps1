# Volumes with MFT records of 4096 bytes, made by format.com: a disk with 4096
# byte sectors, and format /l on a disk with 512 byte sectors.
#   pwsh mk4.ps1 <outdir>
param([string]$Out)
$ErrorActionPreference = 'Stop'
. $PSScriptRoot/vd.ps1
$Out = (New-Item -ItemType Directory -Force $Out).FullName
foreach ($v in '4kn', '4knlarge', 'large') {
	$f = if ($v -eq 'large') { "$PWD\win-large.vhd" } else { "$PWD\win-$v.vhdx" }
	$l = New-Vol $f -Large:($v -like '*large')
	fsutil fsinfo ntfsinfo $l | Select-String 'Bytes Per|Clusters Per' | ForEach-Object { "    $_" }
	"    read $([Vd]::Get("\\.\$l", "$Out\win-$v.raw")) bytes"
	Dismount-DiskImage -ImagePath $f | Out-Null
}
exit 0
