:: Copyright 2026 by Nedim Sabic Sabic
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

:: Toolchain pin (leave empty to use whatever `rustup default` resolves to)
set TOOLCHAIN=

if "%~1"=="build" goto build
if "%~1"=="release" goto release
if "%~1"=="test" goto test
if "%~1"=="check" goto check
if "%~1"=="clippy" goto clippy
if "%~1"=="fmt" goto fmt
if "%~1"=="fmt-check" goto fmt-check
if "%~1"=="deny" goto deny
if "%~1"=="doc" goto doc
if "%~1"=="fuzz" goto fuzz
if "%~1"=="ci" goto ci
if "%~1"=="clean" goto clean
if "%~1"=="deps" goto deps
goto usage

:build
:: Debug build of the program.
cargo %TOOLCHAIN% build
if errorlevel 1 goto fail
goto :EOF

:release
:: Optimized build. build.rs reads the version from the VERSION variable.
cargo %TOOLCHAIN% build --release
if errorlevel 1 goto fail
goto :EOF

:test
:: Run all tests, including the ones that start the program.
cargo %TOOLCHAIN% test --all-targets -- --nocapture
if errorlevel 1 goto fail
cargo %TOOLCHAIN% test --doc
if errorlevel 1 goto fail
goto :EOF

:check
:: Fast type-check without codegen. Good as a pre-commit gate.
cargo %TOOLCHAIN% check --all-targets
if errorlevel 1 goto fail
goto :EOF

:clippy
:: Static analysis. -D warnings promotes every warning to an error, matching
:: how golangci-lint is typically wired to fail CI on any finding. Add or
:: drop lint groups here as the project's tolerance evolves (pedantic/nursery
:: are opt-in and noisier).
cargo %TOOLCHAIN% clippy --all-targets --all-features -- ^
    -D warnings ^
    -D clippy::correctness ^
    -W clippy::perf ^
    -W clippy::complexity ^
    -W clippy::suspicious ^
    -W clippy::missing_safety_doc ^
    -W clippy::not_unsafe_ptr_arg_deref
if errorlevel 1 goto fail
goto :EOF

:fmt
:: Reformat in place
cargo %TOOLCHAIN% fmt --all
if errorlevel 1 goto fail
goto :EOF

:fmt-check
:: Non-mutating check. Fails if anything would be reformatted.
cargo %TOOLCHAIN% fmt --all -- --check
if errorlevel 1 goto fail
goto :EOF

:deny
:: Broader supply-chain checks: license compliance, duplicate dependency
:: versions, banned crates, security advisories. Requires a deny.toml.
cargo deny check
if errorlevel 1 goto fail
goto :EOF

:doc
:: Build rustdoc, denying broken intra-doc links.
set RUSTDOCFLAGS=-D warnings
cargo %TOOLCHAIN% doc --no-deps
if errorlevel 1 goto fail
goto :EOF

:fuzz
:: Fuzz the decoder of the requests. Needs a nightly toolchain, cargo-fuzz and
:: the MSVC AddressSanitizer component. Run from a Developer PowerShell, which
:: puts its runtime DLL on the PATH. FUZZ_ARGS goes to libFuzzer.
if NOT DEFINED FUZZ_TARGET set FUZZ_TARGET=request
if not exist fuzz\corpus\%FUZZ_TARGET% mkdir fuzz\corpus\%FUZZ_TARGET%
cargo +nightly fuzz run %FUZZ_TARGET% fuzz/corpus/%FUZZ_TARGET% fuzz/seeds/%FUZZ_TARGET% -- %FUZZ_ARGS%
if errorlevel 1 goto fail
goto :EOF

:ci
:: Everything CI should gate on, in the order that fails fastest first.
call :fmt-check
if errorlevel 1 goto fail
call :clippy
if errorlevel 1 goto fail
call :check
if errorlevel 1 goto fail
call :test
if errorlevel 1 goto fail
call :deny
if errorlevel 1 goto fail
goto :EOF

:clean
cargo clean
goto :EOF

:deps
:: Install/update the auxiliary cargo subcommands this script relies on.
cargo install cargo-fuzz --locked
cargo install cargo-deny --locked
goto :EOF

:usage
echo Usage: make.bat ^<target^>
echo.
echo   build      debug build
echo   release    optimized build, version baked in
echo   test       run all tests
echo   check      fast type-check, no codegen
echo   clippy     lint (warnings treated as errors)
echo   fmt        reformat sources in place
echo   fmt-check  check formatting without modifying files
echo   deny       license/dupe/ban/advisory checks via deny.toml
echo   doc        build rustdoc, deny broken links
echo   fuzz       run a fuzz target (needs nightly)
echo   ci         fmt-check + clippy + check + test + deny
echo   clean      remove target directory
echo   deps       install/update cargo-deny and cargo-fuzz
goto :EOF

:fail
echo.
echo *** make.bat: target "%~1" failed ***
exit /b 1
