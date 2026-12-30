:: Copyright 2019-2026 by Nedim Sabic Sabic
:: https://www.fibratus.io
:: All Rights Reserved.
::
:: Licensed under the Apache License, Version 2.0 (the "License"); you may
:: not use this file except in compliance with the License. You may obtain
:: a copy of the License at
::
:: http://www.apache.org/licenses/LICENSE-2.0

@echo off
SetLocal EnableDelayedExpansion

set GOLANGCI_LINT_VERSION=2.14.0

set GOBIN=%USERPROFILE%\go\bin

set GOTEST=go test -timeout=10m -v -gcflags=all=-d=checkptr=0
set GOFMT=gofmt -e -s -l -w
set GOLINT=golangci-lint
set GOBENCH=go test -run=NONE -bench=. -benchmem -timeout=20m -gcflags=all=-d=checkptr=0

if NOT DEFINED VERSION (
    set VERSION="0.0.0"
)

FOR /F "tokens=* USEBACKQ" %%F IN (`powershell -Command get-date -format "{dd-MM-yyyy.HH:mm:ss}"`) DO (
    SET BUILD_DATE=%%F
)
set LDFLAGS="-s -w -X github.com/rabbitstack/fibratus/cmd/fibratus/app.version=%VERSION% -X github.com/rabbitstack/fibratus/cmd/fibratus/app.commit=%COMMIT% -X github.com/rabbitstack/fibratus/cmd/fibratus/app.date=%BUILD_DATE%"

:: In case you want to avoid CGO overhead or don't need a specific feature, try tweaking the following compilation tags:
::
:: cap: enables capture support
:: filament: enables running filaments and thus interacting with the CPython interpreter
:: yara: enables YARA scanner via cgo bindings
if NOT DEFINED TAGS (
    set TAGS=""
)

set PKGS=
:: Get the list of packages that we'll use to run tests/linter
for /f %%p in ('go list .\...') do call set "PKGS=%%PKGS%% %%p"


if "%~1"=="build" goto build
if "%~1"=="unit-test" goto unit-test
if "%~1"=="integration-test" goto integration-test
if "%~1"=="lint" goto lint
if "%~1"=="fmt" goto fmt
if "%~1"=="clean" goto clean
if "%~1"=="pkg" goto pkg
if "%~1"=="pkg-slim" goto pkg-slim
if "%~1"=="install" goto install
if "%~1"=="deps" goto deps
if "%~1"=="rsrc" goto rsrc
if "%~1"=="mc" goto mc
if "%~1"=="bench" goto bench

:build
:: set PKG_CONFIG_PATH=pkg-config
go build -ldflags %LDFLAGS% -tags %TAGS% -o .\cmd\fibratus\fibratus.exe .\cmd\fibratus
if errorlevel 1 goto fail
goto :EOF

:unit-test
%GOTEST% -tags %TAGS% %PKGS%
if errorlevel 1 goto fail
goto :EOF

:integration-test
set IPKGS=
for /f "tokens=1" %%p in ('go list -tags integration -f "{{.ImportPath}} {{.TestGoFiles}}" .\... ^| findstr /c:"_integration_test.go"') do call set "IPKGS=%%IPKGS%% %%p"
%GOTEST% -tags integration,%TAGS% %IPKGS%
if errorlevel 1 goto fail
goto :EOF

:lint
%GOLINT% run --timeout 10m
if errorlevel 1 goto fail
goto :EOF

:fmt
%GOFMT% pkg cmd internal
goto :EOF

:deps
go get -v -u github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v%GOLANGCI_LINT_VERSION%
goto :EOF

:rsrc
set RC_VER=%VERSION:.=,%
windres --define RC_VER=%RC_VER% --define VER=%VERSION% -i cmd\fibratus\fibratus.rc -O coff -o cmd\fibratus\fibratus.syso
if errorlevel 1 goto fail
goto :EOF

:mc
:: Generate eventlog message compiler input file
go generate github.com/rabbitstack/fibratus/pkg/util/eventlog
windmc -c -r pkg/util/eventlog/mc pkg/util/eventlog/mc/fibratus.mc
if errorlevel 1 goto fail
goto :EOF

:bench
%GOBENCH% -tags %TAGS% %PKGS%
if errorlevel 1 goto fail
goto :EOF

:pkg
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\package\package.ps1" -Version %VERSION%
if errorlevel 1 goto fail
goto :EOF

:pkg-slim
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\package\package.ps1" -Version %VERSION% -Slim
if errorlevel 1 goto fail
goto :EOF

:clean
del cmd\fibratus\fibratus.exe
goto :EOF

:: Install the dev MSI. This target executes
:: the msiexec in the background, and waits
:: for process completion. Once the command
:: finishes, the install log is dumped to
:: help diagnosing installer failures
:install
echo Installing Fibratus...
start /b /wait msiexec /i fibratus-0.0.0-amd64.msi /qn /l*! install.log
timeout 2 > NUL
type install.log
goto :EOF

:fail
echo Failed with error #%errorlevel%.
exit /b %errorlevel%
