# PowerShell Command Watch

PowerShell Command Watch is a simple PowerShell security tool that watches live PowerShell command history and alerts when suspicious commands are entered.

It is designed for basic defensive security monitoring and learning. The tool looks for common suspicious PowerShell activity such as encoded commands, hidden execution, web downloads, Defender changes, scheduled task creation, and suspicious Windows utilities.

## Features

- Watches PowerShell command history live
- Prints suspicious commands in the terminal
- Detects common suspicious PowerShell keywords
- Alerts on commands linked to downloads, evasion, and persistence
- Lets the user exit cleanly by pressing `Q`
- Simple and easy to modify

## What It Detects

The script looks for suspicious keywords such as:

- `-EncodedCommand`
- `Invoke-Expression`
- `Invoke-WebRequest`
- `DownloadString`
- `ExecutionPolicy Bypass`
- `Set-MpPreference`
- `DisableRealtimeMonitoring`
- `Register-ScheduledTask`
- `certutil`
- `bitsadmin`
- `mshta`
- `rundll32`
- `regsvr32`

## Requirements

- Windows
- PowerShell
- PSReadLine enabled
- The script saved as `PowerShellCommandWatch.ps1`

## How to Run

### 1. Save the script

Save the PowerShell script as:

```powershell
PowerShellCommandWatch.ps1
```

### 2. Open PowerShell

Open **Windows PowerShell** or **Windows Terminal**.

### 3. Go to the script folder

Replace the path below with the folder where your script is saved:

```powershell
cd C:\Path\To\Your\Script
```

### 4. Run the script

Run the script with this command:

```powershell
powershell -ExecutionPolicy Bypass -File .\PowerShellCommandWatch.ps1
```

### 5. Keep the watcher running

Leave the first PowerShell window open. This is where alerts will appear.

### 6. Open a second PowerShell window

Open another PowerShell window to run test commands.

### 7. Run safe test commands

These commands only print text. They do not download files, change settings, or execute suspicious behavior.

```powershell
Write-Host "Invoke-WebRequest test"
```

```powershell
Write-Host "-EncodedCommand test"
```

```powershell
Write-Host "ExecutionPolicy Bypass test"
```

```powershell
Write-Host "Set-MpPreference test"
```

```powershell
Write-Host "DisableRealtimeMonitoring test"
```

```powershell
Write-Host "Register-ScheduledTask test"
```

```powershell
Write-Host "certutil test"
```

```powershell
Write-Host "rundll32 test"
```

```powershell
Write-Host "mshta test"
```

### 8. View the alert

If a suspicious keyword is detected, the first PowerShell window should show an alert like this:

```text
Suspicious PowerShell Command Found
Reason: Invoke-WebRequest
Command:
Write-Host "Invoke-WebRequest test"
```

### 9. Test normal commands

These commands should not trigger an alert:

```powershell
Get-Date
```

```powershell
Get-Service
```

```powershell
Get-Process
```

### 10. Exit the program

To stop the watcher, press:

```text
Q
```

The program will exit cleanly.

## Notes

This tool does not block commands. It only watches PowerShell command history and alerts when suspicious keywords are found.

This project is intended for learning, demonstrations, and basic defensive security monitoring.
