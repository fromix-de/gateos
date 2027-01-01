# Create fresh guests only. Never look up or modify an existing VM by name.
$ErrorActionPreference = 'Stop'
$vbox = Join-Path $env:ProgramFiles 'Oracle/VirtualBox/VBoxManage.exe'
$base = (Resolve-Path "$PSScriptRoot/../test/out").Path
$iso = Join-Path $base 'media80/install80.iso'
if ((Get-FileHash $iso -Algorithm SHA256).Hash -ne 'bc85d747c6ee4354d14fbfeee38087500386a2e9d86fa7b5ab13d840d902aa33') {
    throw 'Expected verified OpenBSD 8.0 amd64 install80.iso'
}
function Invoke-LabVBox {
    & $vbox @args | Out-Null
    if ($LASTEXITCODE) { throw "VBoxManage failed: $($args[0])" }
}
$lab = 'fromix-' + [guid]::NewGuid().ToString('N').Substring(0,12)
$root = New-Item -ItemType Directory -Path (Join-Path $base $lab)
foreach ($role in 'build','bios','efi') {
    $id = [guid]::NewGuid().ToString()
    $name = "$lab-$role"
    $disk = Join-Path $root.FullName "$name/system.vdi"
    Invoke-LabVBox createvm --name $name --uuid $id --ostype OpenBSD_64 --basefolder $root.FullName --register
    Invoke-LabVBox modifyvm $id --memory 2048 --cpus 2 --nic1 none --boot1 dvd --boot2 disk --boot3 none --boot4 none
    Invoke-LabVBox storagectl $id --name SATA --add sata --portcount 2
    Invoke-LabVBox createmedium disk --filename $disk --size 32768 --format VDI
    Invoke-LabVBox storageattach $id --storagectl SATA --port 0 --device 0 --type hdd --medium $disk
    $dvd = 'emptydrive'
    if ($role -eq 'build') {
        $dvd = $iso
    } else {
        Invoke-LabVBox modifyvm $id --firmware $role --nic1 intnet --intnet1 "$lab-mgmt" --nic2 intnet --intnet2 "$lab-int" --nic3 intnet --intnet3 "$lab-ext"
    }
    Invoke-LabVBox storageattach $id --storagectl SATA --port 1 --device 0 --type dvddrive --medium $dvd
    "$role=$id" | Add-Content -LiteralPath (Join-Path $root.FullName 'guests.txt') -Encoding ascii
    Write-Output "$role prepared"
}
