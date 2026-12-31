#!/bin/bash

set -e

# ============================================================
# mpkg Installer / Updater
# ============================================================

GITHUB_USER="MexelRobi"
GITHUB_REPO="mpkg"
GITHUB_BRANCH="main"

INSTALL_PATH="/usr/local/bin/mpkg"

# Raw GitHub base URL
REPO_RAW="https://raw.githubusercontent.com/${GITHUB_USER}/${GITHUB_REPO}/${GITHUB_BRANCH}"

# GitHub API URL for release directory
RELEASE_API="https://api.github.com/repos/${GITHUB_USER}/${GITHUB_REPO}/contents/release?ref=${GITHUB_BRANCH}"

TEMP_FILE="/tmp/mpkg-install-$$"


# ============================================================
# Colors
# ============================================================

RESET='\033[0m'
BOLD='\033[1m'
CYAN='\033[1;36m'
GREEN='\033[1;32m'
RED='\033[1;31m'
YELLOW='\033[1;33m'


# ============================================================
# Functions
# ============================================================

error() {
    echo -e "${RED}ERROR: $1${RESET}"
    rm -f "$TEMP_FILE"
    exit 1
}

ask() {
    local question="$1"

    echo ""
    echo -e "${YELLOW}${BOLD}${question}${RESET}"

    # Read directly from terminal.
    # This also works when the installer is executed through:
    # curl ... | bash
    read -r -p "Continue? (y/N): " answer < /dev/tty

    case "$answer" in
        y|Y|yes|YES)
            return 0
            ;;
        *)
            echo "Cancelled."
            rm -f "$TEMP_FILE"
            exit 0
            ;;
    esac
}

cleanup() {
    rm -f "$TEMP_FILE"
}

trap cleanup EXIT


# ============================================================
# Header
# ============================================================

echo ""
echo -e "${CYAN}${BOLD}============================================================${RESET}"
echo -e "${CYAN}${BOLD} mpkg // Installer${RESET}"
echo -e "${CYAN}${BOLD}============================================================${RESET}"
echo ""


# ============================================================
# Dependencies
# ============================================================

command -v curl >/dev/null 2>&1 || \
    error "curl is required."

command -v python3 >/dev/null 2>&1 || \
    error "python3 is required."


# ============================================================
# Find latest version
# ============================================================

echo "Checking available mpkg versions..."

RELEASE_INDEX=$(curl -fsSL \
    "$RELEASE_API" \
) || error "Could not access the GitHub repository."


LATEST_VERSION=$(echo "$RELEASE_INDEX" | python3 -c '
import json
import sys
import re

try:
    data = json.load(sys.stdin)

    versions = []

    for item in data:
        if item.get("type") != "dir":
            continue

        name = item.get("name", "")

        # Accept versions such as:
        # 1.0
        # 1.1
        # 1.2
        # 1.2.0
        # 1.2.5
        # 2.0
        # 10.5
        if re.fullmatch(r"\d+\.\d+(?:\.\d+)?", name):
            versions.append(name)

    if not versions:
        sys.exit(1)

    def version_key(version):
        parts = [int(x) for x in version.split(".")]
        return tuple(parts + [0] * (3 - len(parts)))

    latest = max(versions, key=version_key)

    print(latest)

except Exception:
    sys.exit(1)
') || error "No valid mpkg version was found."


# ============================================================
# Build download URL
# ============================================================

BINARY_URL="${REPO_RAW}/release/${LATEST_VERSION}/mpkg"


# ============================================================
# Detect existing installation
# ============================================================

echo ""
echo "Latest version: ${LATEST_VERSION}"
echo "Download:       ${BINARY_URL}"
echo "Destination:    ${INSTALL_PATH}"
echo ""

MODE="install"

if [ -f "$INSTALL_PATH" ]; then

    MODE="update"

    echo -e "${YELLOW}${BOLD}Existing mpkg installation detected.${RESET}"
    echo ""

    # Try to determine installed version.
    INSTALLED_VERSION="unknown"

    if "$INSTALL_PATH" --version >/dev/null 2>&1; then
        INSTALLED_VERSION=$(
            "$INSTALL_PATH" --version 2>/dev/null |
            head -n 1
        )
    fi

    echo "Installed version: ${INSTALLED_VERSION}"
    echo "Available version: ${LATEST_VERSION}"
    echo ""

    INSTALLED_SEMVER=$(
        printf '%s\n' "$INSTALLED_VERSION" |
        python3 -c '
import re
import sys

match = re.search(r"(?:^|\s)v?(\d+\.\d+(?:\.\d+)?)", sys.stdin.read())
print(match.group(1) if match else "")
'
    )

    if [ -n "$INSTALLED_SEMVER" ]; then
        VERSION_COMPARISON=$(
            printf '%s\n%s\n' "$INSTALLED_SEMVER" "$LATEST_VERSION" |
            python3 -c '
import sys

def version_key(version):
    parts = [int(x) for x in version.split(".")]
    return tuple(parts + [0] * (3 - len(parts)))

installed, available = sys.stdin.read().splitlines()
installed_key = version_key(installed)
available_key = version_key(available)

if installed_key > available_key:
    print("newer")
elif installed_key == available_key:
    print("equal")
else:
    print("older")
'
        )

        case "$VERSION_COMPARISON" in
            newer)
                echo -e "${GREEN}Installed mpkg ${INSTALLED_SEMVER} is newer than available ${LATEST_VERSION}.${RESET}"
                echo "No downgrade was performed."
                exit 0
                ;;
            equal)
                echo -e "${GREEN}mpkg ${INSTALLED_SEMVER} is already up to date.${RESET}"
                exit 0
                ;;
        esac
    fi

    ask "mpkg is already installed. Update it?"

else

    echo -e "${GREEN}mpkg is not installed.${RESET}"
    echo ""

    ask "Install mpkg?"

fi


# ============================================================
# Download binary
# ============================================================

echo ""
echo "Downloading mpkg ${LATEST_VERSION}..."

curl \
    -fL \
    --progress-bar \
    "$BINARY_URL" \
    -o "$TEMP_FILE" \
    || error "Failed to download mpkg."


# ============================================================
# Basic validation
# ============================================================

if [ ! -s "$TEMP_FILE" ]; then
    error "Downloaded binary is empty."
fi


# Make temporary binary executable.
chmod +x "$TEMP_FILE"


# ============================================================
# macOS quarantine
# ============================================================

# Remove quarantine from downloaded binary if present.
# This is harmless on systems where xattr/quarantine
# is not available.

if command -v xattr >/dev/null 2>&1; then
    xattr -d com.apple.quarantine "$TEMP_FILE" 2>/dev/null || true
fi


# ============================================================
# Verify binary
# ============================================================

if ! "$TEMP_FILE" --version >/dev/null 2>&1; then

    echo ""
    echo -e "${YELLOW}Warning: downloaded binary could not be executed with --version.${RESET}"
    echo ""

    ask "The downloaded file could not be verified. Install it anyway?"

fi


# ============================================================
# Final confirmation
# ============================================================

echo ""
echo -e "${CYAN}${BOLD}Installation Preview${RESET}"
echo ""

echo "Action:       ${MODE}"
echo "Version:      ${LATEST_VERSION}"
echo "Source:       ${BINARY_URL}"
echo "Destination:  ${INSTALL_PATH}"
echo ""

ask "Perform this change?"


# ============================================================
# Install
# ============================================================

echo ""
echo "Installing mpkg..."

sudo mkdir -p /usr/local/bin

sudo cp "$TEMP_FILE" "$INSTALL_PATH"

sudo chmod 755 "$INSTALL_PATH"


# Remove macOS quarantine if present.
if command -v xattr >/dev/null 2>&1; then
    sudo xattr -d com.apple.quarantine \
        "$INSTALL_PATH" \
        2>/dev/null || true
fi


# ============================================================
# Verify installation
# ============================================================

if [ ! -x "$INSTALL_PATH" ]; then
    error "mpkg was copied but is not executable."
fi


# ============================================================
# Finished
# ============================================================

echo ""

if [ "$MODE" = "update" ]; then
    echo -e "${GREEN}${BOLD}SUCCESS: mpkg updated to ${LATEST_VERSION}.${RESET}"
else
    echo -e "${GREEN}${BOLD}SUCCESS: mpkg ${LATEST_VERSION} installed.${RESET}"
fi

echo ""
echo "Installed at:"
echo "  ${INSTALL_PATH}"
echo ""
