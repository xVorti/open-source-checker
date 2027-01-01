@echo off
go build -trimpath -ldflags "-s -w -H windowsgui" -o OpenSourceChecker.exe .
if errorlevel 1 pause
