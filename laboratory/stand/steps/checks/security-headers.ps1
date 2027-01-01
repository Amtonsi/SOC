# Run only after approval in a separate elevated console. Prepare an ACL-restricted destination first.
$ErrorActionPreference='Stop'
$dest='D:\VM\SOC-qa\private\soc52\security-headers'
$dir=[IO.DirectoryInfo]::new($dest)
while($null -ne $dir){
 if(!$dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){exit 51}
 $dir=$dir.Parent
}
if([IO.File]::Exists($dest+'\events.jsonl')){exit 52}
$mode=[System.Diagnostics.Eventing.Reader.PathType]::LogName
$query=[System.Diagnostics.Eventing.Reader.EventLogQuery]::new('Security',$mode)
$query.ReverseDirection=$true
$reader=[System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
$reader.BatchSize=5
$lines=[Collections.Generic.List[string]]::new()
try{
 for($i=0;$i -lt 5;$i++){
   $evt=$reader.ReadEvent()
   if(!$evt){exit 53}
   try{
    $system=@{channel='Security';eventID=$evt.Id;providerName=$evt.ProviderName;systemTime=$evt.TimeCreated.ToUniversalTime().ToString('o');eventRecordID=$evt.RecordId}
    $lines.Add((@{metadata_only=$true;win=@{system=$system}}|ConvertTo-Json -Compress -Depth 4))
   }finally{$evt.Dispose()}
 }
}finally{$reader.Dispose()}
$out=[IO.File]::Open($dest+'\events.jsonl',[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{
 $data=[Text.UTF8Encoding]::new($false).GetBytes(($lines -join [Environment]::NewLine)+[Environment]::NewLine)
 $out.Write($data,0,$data.Length)
}finally{$out.Dispose()}
exit 0
