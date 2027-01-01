param([switch] $Check)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$accounts = @(
    Import-Clixml -LiteralPath (Join-Path $PSScriptRoot 'portal.xml')
    Import-Clixml -LiteralPath (Join-Path $PSScriptRoot 'zadmin.xml')
)
if ($accounts.Count -ne 2 -or ($accounts | Where-Object { !($_ -is [pscredential]) -or $_.Password.Length -lt 16 })) {
    throw 'Не удалось открыть реквизиты текущим профилем Windows'
}
$form = [System.Windows.Forms.Form]::new()
$form.Text = 'SOC   /   Лабораторный доступ'
$form.FormBorderStyle = 'FixedDialog'
$form.StartPosition = 'CenterScreen'
$form.ClientSize = [System.Drawing.Size]::new(676,318)
$form.MaximizeBox = $false
$form.Font = [System.Drawing.Font]::new('Segoe UI',10)
$form.BackColor = [System.Drawing.Color]::FromArgb(247,249,251)
$form.ForeColor = [System.Drawing.Color]::FromArgb(22,43,57)
function Add-AccessCaption ([string] $Text, [int] $Top, [int] $Left, [int] $Width) {
    $label = [System.Windows.Forms.Label]::new()
    $label.Text = $Text
    $label.SetBounds($Left,$Top,$Width,26)
    $form.Controls.Add($label)
}
Add-AccessCaption 'SOC     /     10.77.40.49     /     Изолированная сеть VMware' 20 24 630
Add-AccessCaption 'Удерживайте кнопку, чтобы увидеть пароль выбранной записи.' 52 24 630
$fields = @()
$buttons = @()
for ($n=0; $n -lt 2; $n++) {
    $y = 90+72*$n
    Add-AccessCaption (@('Портал','Zabbix')[$n]+'    /    '+$accounts[$n].UserName) $y 24 619
    $field = [System.Windows.Forms.TextBox]::new()
    $field.ReadOnly = $true
    $field.Font = [System.Drawing.Font]::new('Consolas',11)
    $field.SetBounds(24,($y+24),494,28)
    $field.Text = '••••••••••••'
    $form.Controls.Add($field)
    $fields += $field
    $btn = [System.Windows.Forms.Button]::new()
    $btn.Text = 'Показать'
    $btn.Tag = $n
    $btn.SetBounds(530,($y+22),122,31)
    $btn.Add_MouseDown({
        if ($_.Button -eq 'Left') {
            $slot = [int]$this.Tag
            $fields[$slot].Text = $accounts[$slot].GetNetworkCredential().Password
        }
    })
    $hide = { $fields[[int]$this.Tag].Text = '••••••••••••' }
    $btn.Add_MouseUp($hide)
    $btn.Add_MouseLeave($hide)
    $btn.Add_LostFocus($hide)
    $form.Controls.Add($btn)
    $buttons += $btn
}
Add-AccessCaption 'Сверьте сертификат по файлу soc-root.pem. После смены пароля' 244 24 630
Add-AccessCaption 'этот начальный набор устареет. Окно закроется через 3 минуты.' 268 24 630
$form.Add_Deactivate({foreach ($x in $fields){$x.Text='••••••••••••'}})
$timer = [System.Windows.Forms.Timer]::new()
$timer.Interval = 180000
$timer.Add_Tick({$form.Close()})
try {
    if ($Check) {
        if ($fields.Count -ne 2 -or $buttons.Count -ne 2) {throw 'Неполная форма'}
        Write-Output 'SOC local access form and DPAPI OK'
    } else {
        $timer.Start()
        [void]$form.ShowDialog()
    }
} finally {
    $timer.Dispose()
    $form.Dispose()
}
