# Report-Issue.ps1
# BETA-REPORTER-001: one-click "Report an issue" for internal beta staff.
#
# Runs from the PUBLISHED dist: the stub installed on the staff PC
# (tools/NO4 beta-reporter/Start-BetaReporter.ps1) downloads the dist, verifies every
# file against manifest.json, and runs this script from its local copy. So this
# file, the collectors and the upload config update with every push to main;
# only the stub stays fixed on the PC.
#
# FLOW (the user clicks once, maybe twice):
#   1. Consent dialog, EVERY run: whole-screen screenshot + "no personal
#      information on screen" warning; optional note; send with / without
#      screenshot / cancel.
#   2. The dialog closes, the screen repaints, THEN the screenshot is taken,
#      so the error message underneath is what gets captured, not our window.
#   3. The Collect Support Bundle collectors run (same code as the NO Support
#      Tool, read-only, clinical-data deny-list enforced in SupportBundle.psm1).
#   4. Upload to winconfig-support under beta/<caseId>/beta_<host>_<stamp>_<run>.zip,
#      so beta reports never mix with NO Support Tool bundles.
#   5. Result window: the ZIP name, already on the clipboard, to paste to the
#      testing team. Upload failure: the ZIP is copied to the Desktop instead.
#
# ASCII ONLY in this file: Windows PowerShell 5.1 reads a BOM-less script as
# ANSI, and the dist publishes BOM-less UTF-8.

[CmdletBinding()]
param(
    # Where the stub got the payload: 'fresh' (downloaded this run) or 'cache'
    # (download failed; last good copy). Recorded in beta.json.
    [string]$PayloadSource = 'unknown',
    # The dist manifest's source_ref (WinConfig commit) of the payload.
    [string]$PayloadRef = '',
    # Test hook: build the ZIP, skip the upload, copy it to the Desktop.
    [switch]$NoUpload
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'

$script:ReporterVersion = '1.0.2'
$script:KeyRoot         = 'beta'
$script:ZipPrefix       = 'beta'

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$script:Title = 'Report issue - NO4 Beta Testing'

function Show-BetaMessage {
    param([string]$Text, [System.Windows.Forms.MessageBoxIcon]$Icon = [System.Windows.Forms.MessageBoxIcon]::Information)
    [System.Windows.Forms.MessageBox]::Show($Text, $script:Title, [System.Windows.Forms.MessageBoxButtons]::OK, $Icon) | Out-Null
}

function New-BetaButton {
    param([string]$Text, [System.Windows.Forms.DialogResult]$Result = [System.Windows.Forms.DialogResult]::None)
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text
    $b.AutoSize = $true
    $b.Padding = New-Object System.Windows.Forms.Padding(10, 4, 10, 4)
    $b.Margin = New-Object System.Windows.Forms.Padding(0, 0, 8, 0)
    $b.DialogResult = $Result
    return $b
}

function New-BetaForm {
    param([string]$Text)
    $f = New-Object System.Windows.Forms.Form
    $f.Text = $Text
    $f.StartPosition = 'CenterScreen'
    $f.FormBorderStyle = 'FixedDialog'
    $f.MaximizeBox = $false
    $f.MinimizeBox = $false
    $f.Font = New-Object System.Drawing.Font('Segoe UI', 10)
    $f.AutoSize = $true
    $f.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $f.ShowInTaskbar = $true
    return $f
}

function New-BetaPanel {
    param([string]$Direction = 'TopDown', [int]$Pad = 0)
    $p = New-Object System.Windows.Forms.FlowLayoutPanel
    $p.FlowDirection = [System.Windows.Forms.FlowDirection]::$Direction
    $p.WrapContents = $false
    $p.AutoSize = $true
    $p.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $p.Padding = New-Object System.Windows.Forms.Padding($Pad)
    $p.Margin = New-Object System.Windows.Forms.Padding(0)
    return $p
}

function New-BetaLabel {
    param([string]$Text, [int]$Width = 520, [switch]$Bold, [int]$Bottom = 10)
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $Text
    $l.AutoSize = $true
    $l.MaximumSize = New-Object System.Drawing.Size($Width, 0)
    $l.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, $Bottom)
    if ($Bold) { $l.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold) }
    return $l
}

# -----------------------------------------------------------------------------
# 0. Load the collectors (siblings in the payload: ..\Modules, ..\Config)
# -----------------------------------------------------------------------------
$payloadSrc = Split-Path $PSScriptRoot -Parent
$modulesDir = Join-Path $payloadSrc 'Modules'
try {
    foreach ($m in @('DiagnosticsPackage', 'DiagnosticsUpload', 'SupportBundle', 'DesktopCapture')) {
        Import-Module (Join-Path $modulesDir "$m.psm1") -Force -Global -ErrorAction Stop
    }
} catch {
    Show-BetaMessage -Text "The issue reporter could not start:`n$($_.Exception.Message)`n`nPlease tell the Testing Team." -Icon Error
    return
}

# Compile the screen grab BEFORE the dialog, so the capture is instant once
# the dialog closes (Add-Type takes a second or two on first use).
$grabReady = Initialize-WinConfigScreenGrab

# DPI: powershell.exe is DPI-UNAWARE, so on a scaled display (Surface Pro 6 =
# 2736x1824 at 200%) the screen grab sees the LOGICAL desktop (1368x912) and
# copies only its top-left quarter of the real pixels. Beta report
# 2026-12-08 (SP6) cut the error dialog in half. The capture switches only
# its own thread to per-monitor-aware for the grab and switches back, so the
# dialogs keep Windows' normal scaling. Returns the old context, or
# IntPtr.Zero where the API is missing (before Windows 10 1607).
$dpiReady = $false
try {
    if (-not ('BetaReporter.Dpi' -as [type])) {
        Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; namespace BetaReporter { public static class Dpi { [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context); } }' -ErrorAction Stop
    }
    $dpiReady = $true
} catch { $dpiReady = $false }

# -----------------------------------------------------------------------------
# 1. Consent, every run
# -----------------------------------------------------------------------------
$consent = New-BetaForm -Text $script:Title
$consent.TopMost = $true
$cPanel = New-BetaPanel -Pad 14
$consent.Controls.Add($cPanel)

$cPanel.Controls.Add((New-BetaLabel -Text "You are now ready to collect information about the issue you've encountered with NO4 and send it to the Testing Team."))
$cPanel.Controls.Add((New-BetaLabel -Bold -Text 'Please leave any error messages open and make sure no personal information is visible on screen.'))
$cPanel.Controls.Add((New-BetaLabel -Text 'The screenshot covers your whole screen (all monitors).'))
$cPanel.Controls.Add((New-BetaLabel -Text 'After the information is collected and uploaded, please copy the name of the .zip and share it in the dedicated Teams thread (TBA).' -Bottom 14))
$cPanel.Controls.Add((New-BetaLabel -Text 'What were you doing when it happened? (optional)' -Bottom 4))

$txtNote = New-Object System.Windows.Forms.TextBox
$txtNote.Multiline = $true
$txtNote.AcceptsReturn = $true  # SUP4-37: Enter / Shift+Enter add a new line, never send
$txtNote.Width = 520
$txtNote.Height = 60
$txtNote.MaxLength = 2000
$txtNote.ScrollBars = 'Vertical'
$txtNote.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 14)
$cPanel.Controls.Add($txtNote)

$cButtons = New-BetaPanel -Direction 'LeftToRight'
$btnWith    = New-BetaButton -Text 'Include screenshot and send' -Result ([System.Windows.Forms.DialogResult]::Yes)
$btnWithout = New-BetaButton -Text 'Send without screenshot' -Result ([System.Windows.Forms.DialogResult]::No)
$btnCancel  = New-BetaButton -Text 'Cancel' -Result ([System.Windows.Forms.DialogResult]::Cancel)
$cButtons.Controls.AddRange(@($btnWith, $btnWithout, $btnCancel))
$cPanel.Controls.Add($cButtons)
# SUP4-37: no AcceptButton - sending takes a deliberate click on one of the two send buttons.
$consent.CancelButton = $btnCancel
$consent.Add_Shown({ $this.Activate(); $txtNote.Focus() | Out-Null })

$choice = $consent.ShowDialog()
$note = [string]$txtNote.Text
$consent.Dispose()
if ($choice -ne [System.Windows.Forms.DialogResult]::Yes -and $choice -ne [System.Windows.Forms.DialogResult]::No) { return }
$consentedAt = [datetime]::Now

# -----------------------------------------------------------------------------
# 2. Screenshot (after our dialog is gone and the desktop has repainted)
# -----------------------------------------------------------------------------
$workDir = Join-Path $env:TEMP ("NOBetaReporter-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null
$shot = [ordered]@{ requested = ($choice -eq [System.Windows.Forms.DialogResult]::Yes); captured = $false; error = $null; bytes = $null; pixels = $null; dpiAware = $false; takenLocal = $null }
$attachments = @{}
if ($shot.requested) {
    [System.Windows.Forms.Application]::DoEvents()
    Start-Sleep -Milliseconds 600
    if ($grabReady) {
        try {
            $shotPath = Join-Path $workDir 'screenshot.jpg'
            $oldDpi = [IntPtr]::Zero
            # -4 = DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
            if ($dpiReady) { try { $oldDpi = [BetaReporter.Dpi]::SetThreadDpiAwarenessContext([IntPtr](-4)) } catch { } }
            try {
                [WinConfigDiag.ScreenGrab]::CaptureVirtualScreenJpeg($shotPath, 80)
            } finally {
                if ($oldDpi -ne [IntPtr]::Zero) { [void][BetaReporter.Dpi]::SetThreadDpiAwarenessContext($oldDpi) }
            }
            $shot.dpiAware = ($oldDpi -ne [IntPtr]::Zero)
            try {
                $img = [System.Drawing.Image]::FromFile($shotPath)
                $shot.pixels = "$($img.Width)x$($img.Height)"
                $img.Dispose()
            } catch { }
            $shot.captured = $true
            $shot.bytes = (Get-Item -LiteralPath $shotPath).Length
            $shot.takenLocal = [datetime]::Now.ToString('o')
            $attachments['screenshot.jpg'] = $shotPath
        } catch {
            $shot.error = $_.Exception.Message
        }
    } else {
        $shot.error = "screen grab unavailable: $(Get-WinConfigDesktopCaptureError -Part ScreenGrab)"
    }
}

$caseId = ''
try { $caseId = Get-WinConfigSupportCaseIdPrefill } catch { $caseId = '' }
$caseId = ConvertTo-WinConfigSupportCaseId -CaseId $caseId

$betaInfo = [ordered]@{
    schema          = 1
    channel         = 'beta'
    reporterVersion = $script:ReporterVersion
    payloadSource   = $PayloadSource
    payloadRef      = $PayloadRef
    caseId          = $caseId
    userName        = $env:USERNAME
    computerName    = $env:COMPUTERNAME
    note            = $note
    consentedLocal  = $consentedAt.ToString('o')
    screenshot      = $shot
}
$betaJsonPath = Join-Path $workDir 'beta.json'
($betaInfo | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $betaJsonPath -Encoding UTF8
$attachments['beta.json'] = $betaJsonPath

# -----------------------------------------------------------------------------
# 3. Collect (progress window; collectors run in isolated runspaces with
#    timeouts, the callback pumps the UI between them)
# -----------------------------------------------------------------------------
$prog = New-BetaForm -Text $script:Title
$prog.ControlBox = $false
$pPanel = New-BetaPanel -Pad 14
$prog.Controls.Add($pPanel)
$pPanel.Controls.Add((New-BetaLabel -Bold -Text 'Collecting diagnostic information...'))
$pPanel.Controls.Add((New-BetaLabel -Text 'This usually takes one to two minutes. You can keep working; this window closes by itself.'))
$pBar = New-Object System.Windows.Forms.ProgressBar
$pBar.Width = 520
$pBar.Minimum = 0
$pBar.Maximum = 100
$pBar.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
$pPanel.Controls.Add($pBar)
$pStatus = New-BetaLabel -Text 'Starting...' -Bottom 0
$pPanel.Controls.Add($pStatus)
$prog.Show()
[System.Windows.Forms.Application]::DoEvents()

$progress = {
    param($CollectorId, $Status, $Index, $Total)
    if ($Total -gt 0) {
        $pBar.Maximum = [int]$Total
        $completed = if ($Status -eq 'Running') { [int]$Index - 1 } else { [int]$Index }
        $pBar.Value = [Math]::Max(0, [Math]::Min([int]$Total, $completed))
        $pStatus.Text = "Step $Index of $Total"
    }
    [System.Windows.Forms.Application]::DoEvents()
}.GetNewClosure()

$bundle = New-WinConfigSupportBundle -CaseId $caseId -ProgressCallback $progress -Attachments $attachments -ZipPrefix $script:ZipPrefix

# -----------------------------------------------------------------------------
# 4. Upload under beta/<caseId>/ (Support channel bucket)
# -----------------------------------------------------------------------------
$upload = $null
if ($bundle.ZipPath -and -not $NoUpload) {
    $pStatus.Text = 'Sending to the Testing Team...'
    $pBar.Value = $pBar.Maximum
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $cfg = Get-WinConfigDiagnosticsUploadConfig -Channel Support
        if ($cfg.Provider -eq 'R2') {
            $upload = Send-WinConfigDiagnosticPackage -PackagePath $bundle.ZipPath -Config $cfg `
                -Metadata @{ RunId = $bundle.RunId; CaseId = $bundle.CaseId; Channel = 'beta' } `
                -FolderPrefix "$($script:KeyRoot)/$($bundle.CaseId)"
        } else {
            $upload = [pscustomobject]@{ Status = 'Skipped'; Error = 'no upload credentials in this build' }
        }
    } catch {
        $upload = [pscustomobject]@{ Status = 'Failed'; Error = $_.Exception.Message }
    }
}
$prog.Close()
$prog.Dispose()

$uploaded = ($upload -and $upload.Status -eq 'Uploaded' -and $upload.Provider -eq 'R2')
$zipName = if ($bundle.ZipPath) { Split-Path $bundle.ZipPath -Leaf } else { $null }

# Not uploaded: keep the ZIP where the user can find it (the run folder lives
# in TEMP). Desktop, falling back to Documents.
$savedPath = $null
if ($bundle.ZipPath -and -not $uploaded) {
    foreach ($dir in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments'))) {
        if (-not $dir) { continue }
        try {
            $savedPath = Join-Path $dir $zipName
            Copy-Item -LiteralPath $bundle.ZipPath -Destination $savedPath -Force -ErrorAction Stop
            break
        } catch { $savedPath = $null }
    }
}

# -----------------------------------------------------------------------------
# 5. Result: the name to paste, already on the clipboard
# -----------------------------------------------------------------------------
if (-not $zipName) {
    Show-BetaMessage -Icon Error -Text "The report could not be created.`n$($bundle.Error)`n`nPlease tell the Testing Team what happened."
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    return
}

$copied = $false
try { [System.Windows.Forms.Clipboard]::SetText($zipName); $copied = $true } catch { }

$done = New-BetaForm -Text $script:Title
$done.TopMost = $true
$dPanel = New-BetaPanel -Pad 14
$done.Controls.Add($dPanel)

if ($uploaded) {
    $dPanel.Controls.Add((New-BetaLabel -Bold -Text 'Report sent to the Testing Team. Thank you!'))
    $msg = if ($copied) { 'The name of the .zip below is already copied. Paste it (Ctrl+V) in the dedicated Teams thread (TBA).' } else { 'Copy the name of the .zip below and share it in the dedicated Teams thread (TBA).' }
    $dPanel.Controls.Add((New-BetaLabel -Text $msg))
} else {
    $dPanel.Controls.Add((New-BetaLabel -Bold -Text 'The report could NOT be sent.'))
    $where = if ($savedPath) { "It was saved here instead:`n$savedPath" } else { "It is here:`n$($bundle.ZipPath)" }
    $dPanel.Controls.Add((New-BetaLabel -Text "$where`n`nPlease send that file to the Testing Team, together with the name below."))
}
if (-not $shot.requested) {
    $dPanel.Controls.Add((New-BetaLabel -Text 'No screenshot was included.'))
} elseif (-not $shot.captured) {
    $dPanel.Controls.Add((New-BetaLabel -Text 'The screenshot could not be taken; the rest of the report is complete.'))
}

$txtName = New-Object System.Windows.Forms.TextBox
$txtName.ReadOnly = $true
$txtName.Width = 520
$txtName.Font = New-Object System.Drawing.Font('Consolas', 10)
$txtName.Text = $zipName
$txtName.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 14)
$dPanel.Controls.Add($txtName)

$dButtons = New-BetaPanel -Direction 'LeftToRight'
$btnCopy = New-BetaButton -Text 'Copy name'
$btnCopy.Tag = $zipName
$btnCopy.Add_Click({
    try { [System.Windows.Forms.Clipboard]::SetText([string]$this.Tag); $this.Text = 'Copied!' } catch { $this.Text = 'Copy failed - select the name above' }
})
$dButtons.Controls.Add($btnCopy)
if ($savedPath) {
    $btnOpen = New-BetaButton -Text 'Show file'
    $btnOpen.Tag = $savedPath
    $btnOpen.Add_Click({ Start-Process explorer.exe -ArgumentList "/select,`"$([string]$this.Tag)`"" })
    $dButtons.Controls.Add($btnOpen)
}
$btnClose = New-BetaButton -Text 'Close' -Result ([System.Windows.Forms.DialogResult]::OK)
$dButtons.Controls.Add($btnClose)
$dPanel.Controls.Add($dButtons)
$done.AcceptButton = $btnClose
$done.CancelButton = $btnClose
$done.Add_Shown({ $this.Activate() })
$done.ShowDialog() | Out-Null
$done.Dispose()

# The ZIP and run folder are in TEMP; the screenshot copy in $workDir is ours.
Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
if ($uploaded -and $bundle.RunFolder) { Remove-Item -LiteralPath $bundle.RunFolder -Recurse -Force -ErrorAction SilentlyContinue }
if ($uploaded) { Remove-Item -LiteralPath $bundle.ZipPath -Force -ErrorAction SilentlyContinue }
