#!/usr/bin/env bash
# Prepare a fresh Linux checkout for a research run: PowerShell 7, PyYAML, and the local
# knowledge index. Safe to run repeatedly. It never builds or runs analyzed source.
set -euo pipefail

cd "$(dirname "$0")/.."

PWSH_VERSION="7.4.6"
PWSH_DIR="${PWSH_DIR:-$HOME/.local/share/powershell-$PWSH_VERSION}"
BIN_DIR="$HOME/.local/bin"

if ! command -v pwsh >/dev/null 2>&1 && [ ! -x "$BIN_DIR/pwsh" ]; then
    case "$(uname -m)" in
        x86_64) arch=x64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
    esac
    base="https://github.com/PowerShell/PowerShell/releases/download/v$PWSH_VERSION"
    archive="powershell-$PWSH_VERSION-linux-$arch.tar.gz"
    download="$(mktemp -d)"
    curl -fsSL --retry 3 -o "$download/$archive" "$base/$archive"
    curl -fsSL --retry 3 -o "$download/hashes.sha256" "$base/hashes.sha256"
    expected="$(tr -d '\r\357\273\277' < "$download/hashes.sha256" | awk -v f="$archive" '{ sub(/^\*/, "", $2) } $2 == f { print tolower($1) }')"
    actual="$(sha256sum "$download/$archive" | cut -d' ' -f1)"
    if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
        echo "PowerShell archive checksum mismatch" >&2
        exit 1
    fi
    mkdir -p "$PWSH_DIR" "$BIN_DIR"
    tar -xzf "$download/$archive" -C "$PWSH_DIR"
    chmod +x "$PWSH_DIR/pwsh"
    ln -sf "$PWSH_DIR/pwsh" "$BIN_DIR/pwsh"
    rm -rf "$download"
fi
export PATH="$BIN_DIR:$PATH"
# Minimal images may lack libicu. Generated ordering is ordinal, so cultures are not needed.
export DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1

python3 -c 'import yaml' 2>/dev/null \
    || python3 -m pip install --quiet --user pyyaml \
    || python3 -m pip install --quiet --user --break-system-packages pyyaml

pwsh -NoProfile -Command '"PowerShell $($PSVersionTable.PSVersion)"'
python3 tools/knowledge/cli.py index
echo 'Cloud setup complete. In each new shell run:'
echo '  export PATH="$HOME/.local/bin:$PATH" DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1'
