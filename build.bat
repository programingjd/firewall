@echo off
rem Builds with the openssl feature, compiling OpenSSL from source.
rem This needs a complete perl (the one from Git for Windows lacks modules): Strawberry Perl, in .perl
setlocal
if not exist "%~dp0.perl\perl\bin\perl.exe" (
    echo perl not found in "%~dp0.perl": unzip the portable Strawberry Perl there, from https://strawberryperl.com
    exit /b 1
)
set "PATH=%~dp0.perl\perl\bin;%PATH%"
cd /d "%~dp0"
cargo build --features openssl,openssl/vendored %*
