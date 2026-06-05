# ==================================================
# PowerShell Command Watch
# ==================================================
# Purpose:
# This script watches your PowerShell history file live.
# If a new command contains suspicious keywords, it prints
# an alert in the terminal.
#
# Example suspicious activity:
# - Encoded PowerShell commands
# - Web download commands
# - Hidden PowerShell windows
# - Defender bypass attempts
# - Scheduled task persistence
# - Common malware utility commands
#
# Added improvements:
# - Adds timestamps to alerts
# - Saves alerts to a CSV file
# - Allows optional custom keywords from keywords.txt
#
# Press Q to quit the program.
# ==================================================

Write-Host "Starting PowerShell Command Watch..." -ForegroundColor Cyan
Write-Host "Press Q to quit."
Write-Host ""

# This makes PowerShell save commands to the history file right away.
# Without this, commands may not appear in the history file immediately.
Set-PSReadLineOption -HistorySaveStyle SaveIncrementally

# This gets the actual PowerShell history file path for the current user.
# This is better than hardcoding the path because it can be different on systems.
$historyFile = (Get-PSReadLineOption).HistorySavePath

# This is the file where suspicious alerts will be saved.
# This helps with later review and analysis.
$alertLog = "PowerShellCommandWatch_Alerts.csv"

Write-Host "Watching history file:" -ForegroundColor Cyan
Write-Host $historyFile
Write-Host ""

Write-Host "Saving alerts to:" -ForegroundColor Cyan
Write-Host $alertLog
Write-Host ""

# Suspicious keywords to look for.
# These are commands or options commonly seen in malicious PowerShell activity.
$suspiciousKeywords = @(
    # Encoded or hidden PowerShell
    "-EncodedCommand",
    "-enc",
    "FromBase64String",
    "-nop",
    "-NoProfile",
    "-w hidden",
    "-WindowStyle Hidden",

    # PowerShell execution and script abuse
    "IEX",
    "Invoke-Expression",
    "ExecutionPolicy Bypass",

    # Download activity
    "Invoke-WebRequest",
    "iwr",
    "Invoke-RestMethod",
    "irm",
    "DownloadString",
    "DownloadFile",
    "WebClient",
    "Start-BitsTransfer",

    # Defender tampering
    "Set-MpPreference",
    "Add-MpPreference",
    "Remove-MpPreference",
    "DisableRealtimeMonitoring",
    "ExclusionPath",
    "ExclusionProcess",

    # Common suspicious file locations
    "AppData",
    "Temp",
    "ProgramData",
    "Users\Public",

    # Persistence methods
    "Register-ScheduledTask",
    "New-ScheduledTask",
    "schtasks",
    "New-Service",
    "reg add",

    # Common malware utilities
    "certutil",
    "bitsadmin",
    "mshta",
    "rundll32",
    "regsvr32"
)

# Optional custom keyword file.
# If a file named keywords.txt exists in the same folder, the script will load it.
# This lets users add more detection terms without editing the main script.
$customKeywordFile = "keywords.txt"

if (Test-Path $customKeywordFile) {
    $customKeywords = Get-Content $customKeywordFile
    $suspiciousKeywords += $customKeywords

    Write-Host "Loaded custom keywords from keywords.txt" -ForegroundColor Green
    Write-Host ""
}

# Count the number of lines already in the history file.
# This prevents old commands from triggering alerts when the script starts.
if (Test-Path $historyFile) {
    $lastLineCount = (Get-Content $historyFile).Count
} else {
    $lastLineCount = 0
}

Write-Host "Live monitoring started..." -ForegroundColor Green
Write-Host ""

# Main loop.
# The script keeps running until the user presses Q.
while ($true) {

    # Check if the user pressed a key.
    # If the user presses Q, the script exits cleanly.
    if ([Console]::KeyAvailable) {
        $key = [Console]::ReadKey($true)

        if ($key.Key -eq "Q") {
            Write-Host ""
            Write-Host "Exiting PowerShell Command Watch. Goodbye!" -ForegroundColor Green
            break
        }
    }

    # Read the current PowerShell history file.
    # This contains commands recently typed by the user.
    $commands = Get-Content $historyFile -ErrorAction SilentlyContinue

    # Only continue if new commands were added to the history file.
    if ($commands.Count -gt $lastLineCount) {

        # Get only the new commands since the last check.
        $newCommands = $commands[$lastLineCount..($commands.Count - 1)]

        # Review each new command one at a time.
        foreach ($command in $newCommands) {

            # This list stores any suspicious keywords found in the command.
            $matchedKeywords = @()

            # Check the command against each suspicious keyword.
            foreach ($keyword in $suspiciousKeywords) {

                # Regex escape is used so special characters like "-" do not break matching.
                if ($command -match [regex]::Escape($keyword)) {
                    $matchedKeywords += $keyword
                }
            }

            # If one or more suspicious keywords were found, print an alert.
            if ($matchedKeywords.Count -gt 0) {

                # Add a timestamp so alerts are easier to review later.
                $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

                Write-Host "----------------------------------------" -ForegroundColor DarkGray
                Write-Host "Suspicious PowerShell Command Found" -ForegroundColor Yellow

                # Show when the command was detected.
                Write-Host "Time: $timestamp"

                # Show why the command was flagged.
                Write-Host "Reason: $($matchedKeywords -join ', ')"

                # Show the full command that triggered the alert.
                Write-Host "Command:" -ForegroundColor Cyan
                Write-Host $command
                Write-Host ""

                # Save the alert to a CSV file for later review.
                $alert = [PSCustomObject]@{
                    Time    = $timestamp
                    Reason  = ($matchedKeywords -join ", ")
                    Command = $command
                }

                $alert | Export-Csv -Path $alertLog -Append -NoTypeInformation
            }
        }

        # Update the line count so the same commands are not checked again.
        $lastLineCount = $commands.Count
    }

    # Wait 1 second before checking again.
    # This keeps the script from using too much CPU.
    Start-Sleep -Seconds 1
}
```
