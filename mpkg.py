#!/usr/bin/env python3

import os
import sys
import shutil
import json
import subprocess


# ============================================================
# Configuration
# ============================================================

DB_PATH = "/usr/local/var/mpkg/registry.json"
CACHE_DIR = "/usr/local/var/mpkg/cache"
MPKG_DIR = "/usr/local/var/mpkg"

# Directories that are NEVER allowed to be modified.
BLACKLIST = [
    "/System",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/private/var/vm",
    "/etc/master.passwd",
]

# Sensitive directories.
ASK_LIST = [
    "/Applications",
    "/Library",
    "/usr/local/bin",
    "/usr/local/lib",
]

# mpkg's own files.
MPKG_PROTECTED = [
    DB_PATH,
    CACHE_DIR,
]


# ============================================================
# Colors
# ============================================================

RESET = "\033[0m"
BOLD = "\033[1m"
CYAN = "\033[1;36m"
GREEN = "\033[1;32m"
RED = "\033[1;31m"
YELLOW = "\033[1;33m"
MAGENTA = "\033[1;35m"
BLUE = "\033[1;34m"


# ============================================================
# Output helpers
# ============================================================

def print_header(title):
    print(CYAN + "=" * 60)
    print(f" mpkg // {title}")
    print("=" * 60 + RESET)


def print_success(msg):
    print(f"{GREEN}SUCCESS: {msg}{RESET}")


def print_error(msg, exit_code=1):
    print(f"{RED}ERROR: {msg}{RESET}")
    sys.exit(exit_code)


# ============================================================
# Path security
# ============================================================

def normalize_path(path):
    """
    Convert a path into a canonical absolute path.
    """
    return os.path.realpath(
        os.path.abspath(
            os.path.normpath(path)
        )
    )


def has_traversal(path):
    """
    Reject unsafe path components.
    """
    if not isinstance(path, str):
        return True

    if "\x00" in path:
        return True

    if "\\" in path:
        return True

    if os.path.isabs(path):
        return True

    components = path.replace(os.sep, "/").split("/")

    for component in components:
        if component in (".", ".."):
            return True

    return False


def is_same_or_inside(path, directory):
    """
    True if path is the directory itself or located below it.
    """
    path = normalize_path(path)
    directory = normalize_path(directory)

    try:
        return os.path.commonpath([path, directory]) == directory
    except ValueError:
        return False


def path_in_list(path, path_list):
    """
    Check whether a path is inside any protected directory/path.
    """
    path = normalize_path(path)

    for protected in path_list:
        protected = normalize_path(protected)

        if path == protected or is_same_or_inside(path, protected):
            return protected

    return None


def check_path_security(dest):
    """
    Returns:

        ("BLOCKED", reason)
        ("ASK", reason)
        ("OK", None)
    """

    if not os.path.isabs(dest):
        return "BLOCKED", "Destination path is not absolute."

    dest = normalize_path(dest)

    # --------------------------------------------------------
    # Absolute blacklist
    # --------------------------------------------------------

    blocked = path_in_list(dest, BLACKLIST)

    if blocked:
        return (
            "BLOCKED",
            f"path is inside blacklisted system directory: {blocked}"
        )

    # --------------------------------------------------------
    # mpkg itself
    # --------------------------------------------------------

    mpkg_protected = path_in_list(dest, MPKG_PROTECTED)

    if mpkg_protected:
        return (
            "ASK",
            f"path modifies mpkg protected area: {mpkg_protected}"
        )

    # --------------------------------------------------------
    # Sensitive directories
    # --------------------------------------------------------

    sensitive = path_in_list(dest, ASK_LIST)

    if sensitive:
        return (
            "ASK",
            f"path is inside sensitive directory: {sensitive}"
        )

    return "OK", None


# ============================================================
# Database
# ============================================================

def init_system():
    os.makedirs(
        os.path.dirname(DB_PATH),
        exist_ok=True
    )

    os.makedirs(
        CACHE_DIR,
        exist_ok=True
    )

    if not os.path.exists(DB_PATH):
        with open(DB_PATH, "w") as f:
            json.dump({}, f, indent=4)


def load_db():
    try:
        with open(DB_PATH, "r") as f:
            data = json.load(f)

        if not isinstance(data, dict):
            print_error("Package registry is corrupted.")

        return data

    except json.JSONDecodeError:
        print_error("Package registry contains invalid JSON.")

    except FileNotFoundError:
        init_system()
        return {}


def save_db(db):
    temp_path = DB_PATH + ".tmp"

    with open(temp_path, "w") as f:
        json.dump(db, f, indent=4)

    os.replace(temp_path, DB_PATH)


# ============================================================
# Package ownership
# ============================================================

def find_file_owner(path, db, ignore_repo=None):
    """
    Find which installed package owns a specific path.
    """
    path = normalize_path(path)

    for repo, info in db.items():

        if repo == ignore_repo:
            continue

        for owned_file in info.get("files", []):

            try:
                owned_file = normalize_path(owned_file)
            except Exception:
                continue

            if owned_file == path:
                return repo

    return None


def find_conflicts(files_to_copy, db, current_repo=None):
    """
    Detect package-to-package file conflicts.
    """
    conflicts = []

    for src, dest in files_to_copy:

        owner = find_file_owner(
            dest,
            db,
            ignore_repo=current_repo
        )

        if owner:
            conflicts.append({
                "path": dest,
                "owner": owner,
                "incoming": current_repo
            })

    return conflicts


def print_conflicts(conflicts, incoming_repo):
    print(f"\n{RED}{BOLD}PACKAGE CONFLICTS DETECTED{RESET}")
    print()

    for conflict in conflicts:

        print(
            f"{RED}[CONFLICT]{RESET} "
            f"{conflict['path']}"
        )

        print(
            f"           installed: {conflict['owner']}"
        )

        print(
            f"           requested: {incoming_repo}"
        )

        print()


# ============================================================
# Package source analysis
# ============================================================

def analyze_package(pkg_source_dir):
    """
    Analyze the mpkg directory and generate destination paths.

    Returns:
        [(source_path, destination_path), ...]
    """

    files_to_copy = []

    for root, dirs, files in os.walk(
        pkg_source_dir,
        followlinks=False
    ):

        # Reject symlinked directories.

        for directory in list(dirs):

            full_dir = os.path.join(
                root,
                directory
            )

            if os.path.islink(full_dir):
                print_error(
                    f"Package contains a symlinked directory: {full_dir}"
                )

        for file in files:

            src_path = os.path.join(
                root,
                file
            )

            # Reject symlinked files.

            if os.path.islink(src_path):
                print_error(
                    f"Package contains a symlinked file: {src_path}"
                )

            rel_path = os.path.relpath(
                src_path,
                pkg_source_dir
            )

            # Path traversal protection

            if has_traversal(rel_path):
                print_error(
                    f"Unsafe package path detected: {rel_path}"
                )

            normalized_rel = os.path.normpath(rel_path)

            if normalized_rel != rel_path:
                print_error(
                    f"Unsafe/non-canonical package path: {rel_path}"
                )

            # Destination always starts at filesystem root.

            dest_path = normalize_path(
                os.path.join(
                    "/",
                    rel_path
                )
            )

            # Prevent escaping /

            if not is_same_or_inside(
                dest_path,
                "/"
            ):
                print_error(
                    f"Package path escapes filesystem root: {rel_path}"
                )

            files_to_copy.append(
                (
                    src_path,
                    dest_path
                )
            )

    return files_to_copy


# ============================================================
# Uninstall
# ============================================================

def uninstall_package(repo, silent=False):

    if not silent:
        print_header(
            f"Uninstalling {repo}"
        )

    db = load_db()

    if repo not in db:

        if not silent:
            print_error(
                f"Package '{repo}' is not installed."
            )

        return False

    files = db[repo].get(
        "files",
        []
    )

    for file in files:

        file = normalize_path(file)

        if os.path.exists(file):

            try:

                # Never accidentally remove protected system paths.

                security, reason = check_path_security(file)

                if security == "BLOCKED":

                    if not silent:
                        print(
                            f"{RED}Blocked removal: {file}{RESET}"
                        )

                    continue

                os.remove(file)

                if not silent:
                    print(
                        f"Removed: {file}"
                    )

                # Remove empty directories upwards.

                dirname = os.path.dirname(file)

                while dirname != "/":

                    # Never delete protected directories.

                    if path_in_list(
                        dirname,
                        BLACKLIST + MPKG_PROTECTED
                    ):
                        break

                    try:

                        if not os.path.isdir(dirname):
                            break

                        if os.listdir(dirname):
                            break

                        os.rmdir(dirname)

                        if not silent:
                            print(
                                f"Removed empty directory: {dirname}"
                            )

                        dirname = os.path.dirname(dirname)

                    except OSError:
                        break

            except Exception as e:

                if not silent:
                    print(
                        f"{RED}Could not remove "
                        f"{file}: {e}{RESET}"
                    )

        else:

            if not silent:
                print(
                    f"Skipped (already missing): {file}"
                )

    del db[repo]

    save_db(db)

    if not silent:
        print_success(
            f"Successfully uninstalled {repo}"
        )

    return True


# ============================================================
# Installation
# ============================================================

def install_package(repo, noclean=False):

    db = load_db()

    # --------------------------------------------------------
    # Validate repository name
    # --------------------------------------------------------

    if not isinstance(repo, str):
        print_error(
            "Invalid repository name."
        )

    repo = repo.strip()

    if not repo:
        print_error(
            "Repository name cannot be empty."
        )

    if repo.startswith("-"):
        print_error(
            "Invalid repository name."
        )

    if repo.count("/") != 1:
        print_error(
            "Repository must have the format: user/repository"
        )

    # --------------------------------------------------------
    # Determine whether this is an update
    # --------------------------------------------------------

    is_update = repo in db

    if is_update:

        print(
            f"{BLUE}-> Package '{repo}' is already installed."
            f"{RESET}"
        )

        print(
            f"{BLUE}-> This installation will replace the "
            f"existing version.{RESET}"
        )

    print_header(
        f"{'Updating' if is_update else 'Installing'} {repo}"
    )

    # --------------------------------------------------------
    # Clone repository into cache
    # --------------------------------------------------------

    repo_url = (
        f"https://github.com/{repo}.git"
    )

    target_cache = os.path.join(
        CACHE_DIR,
        repo.replace("/", "_")
    )

    if os.path.exists(target_cache):
        shutil.rmtree(target_cache)

    print(
        f"-> Cloning repository from {repo_url}..."
    )

    try:

        subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                repo_url,
                target_cache
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

    except subprocess.CalledProcessError:

        print_error(
            "Failed to clone repository. "
            "Check the repository name or network connection."
        )

    # --------------------------------------------------------
    # mpkg folder
    # --------------------------------------------------------

    pkg_source_dir = os.path.join(
        target_cache,
        "mpkg"
    )

    if not os.path.isdir(pkg_source_dir):

        print_error(
            "The 'mpkg' directory was not found "
            "inside the repository."
        )

    # --------------------------------------------------------
    # mpkgexec
    # --------------------------------------------------------

    exec_script_src = os.path.join(
        target_cache,
        "mpkgexec"
    )

    has_exec_script = (
        os.path.isfile(exec_script_src)
    )

    if os.path.islink(exec_script_src):

        print_error(
            "The 'mpkgexec' file must not be a symlink."
        )

    # --------------------------------------------------------
    # Remove .git before deployment
    # --------------------------------------------------------

    git_dir = os.path.join(
        target_cache,
        ".git"
    )

    if os.path.exists(git_dir):
        shutil.rmtree(git_dir)

    # --------------------------------------------------------
    # Analyze package
    # --------------------------------------------------------

    files_to_copy = analyze_package(
        pkg_source_dir
    )

    if not files_to_copy:

        print_error(
            "No files found inside the 'mpkg' directory."
        )

    # --------------------------------------------------------
    # Security analysis
    # --------------------------------------------------------

    print(
        f"\n{YELLOW}Target Paths Overview:{RESET}"
    )

    requires_approval = False

    for src, dest in files_to_copy:

        status, reason = check_path_security(dest)

        if status == "BLOCKED":

            print(
                f"  {RED}[BLOCKED]{RESET} "
                f"{dest}"
            )

            print(
                f"           {reason}"
            )

            print_error(
                "Installation aborted due to "
                "blacklisted/unsafe path."
            )

        elif status == "ASK":

            print(
                f"  {MAGENTA}[SENSITIVE]{RESET} "
                f"{dest}"
            )

            print(
                f"           {reason}"
            )

            requires_approval = True

        else:

            print(
                f"  {GREEN}[OK]{RESET} "
                f"{dest}"
            )

    # --------------------------------------------------------
    # Package ownership conflicts
    # --------------------------------------------------------

    conflicts = find_conflicts(
        files_to_copy,
        db,
        current_repo=repo
    )

    if conflicts:

        print_conflicts(
            conflicts,
            repo
        )

        print_error(
            "Installation aborted because another "
            "installed package owns one or more "
            "target paths."
        )

    # --------------------------------------------------------
    # Post-install script
    # --------------------------------------------------------

    if has_exec_script:

        print(
            f"  {BLUE}[SCRIPT]{RESET} "
            "mpkgexec (will run post-install)"
        )

    # --------------------------------------------------------
    # Sensitive path confirmation
    # --------------------------------------------------------

    if requires_approval:

        print(
            f"\n{MAGENTA}{BOLD}"
            "WARNING: This package modifies "
            "protected/sensitive directories."
            f"{RESET}"
        )

        print(
            "The affected paths were shown above."
        )

        choice = input(
            "\nDo you explicitly allow these "
            "modifications? (y/N): "
        ).strip().lower()

        if choice != "y":

            print_error(
                "Installation cancelled by user."
            )

    # --------------------------------------------------------
    # Installation confirmation
    # --------------------------------------------------------

    choice = input(
        "\nDo you want to proceed with the "
        "installation? (y/N): "
    ).strip().lower()

    if choice != "y":

        print_error(
            "Installation cancelled by user."
        )

    # --------------------------------------------------------
    # Update
    # --------------------------------------------------------

    if is_update:

        print(
            f"\n{BLUE}-> Removing previous version...{RESET}"
        )

        if not uninstall_package(
            repo,
            silent=True
        ):

            print_error(
                "Failed to remove previous package version."
            )

        print(
            f"{BLUE}-> Previous version removed."
            f"{RESET}"
        )

    # --------------------------------------------------------
    # Copy files
    # --------------------------------------------------------

    installed_files = []

    print(
        f"\n{BLUE}-> Deploying package files..."
        f"{RESET}"
    )

    try:

        for src, dest in files_to_copy:

            # Re-check security immediately before writing.

            status, reason = check_path_security(dest)

            if status == "BLOCKED":

                raise RuntimeError(
                    f"Security check failed for "
                    f"{dest}: {reason}"
                )

            parent = os.path.dirname(dest)

            os.makedirs(
                parent,
                exist_ok=True
            )

            shutil.copy2(
                src,
                dest
            )

            installed_files.append(dest)

            # Remove macOS quarantine.

            subprocess.run(
                [
                    "xattr",
                    "-d",
                    "com.apple.quarantine",
                    dest
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            # ------------------------------------------------
            # Executable detection
            # ------------------------------------------------

            filename = os.path.basename(dest)

            path_components = dest.split(os.sep)

            is_executable_path = (
                "bin" in path_components
                or "sbin" in path_components
            )

            has_executable_ext = (
                filename.endswith(".py")
                or filename.endswith(".sh")
            )

            is_extensionless = (
                "." not in filename
            )

            if (
                is_executable_path
                or has_executable_ext
                or is_extensionless
            ):

                os.chmod(
                    dest,
                    0o755
                )

                print(
                    f"{GREEN}Deployed & Executable:"
                    f"{RESET} {dest}"
                )

            else:

                print(
                    f"Deployed: {dest}"
                )

    except Exception as e:

        print(
            f"{RED}Installation failed: {e}{RESET}"
        )

        print(
            f"{YELLOW}-> Rolling back installed files..."
            f"{RESET}"
        )

        for installed in reversed(
            installed_files
        ):

            try:

                if os.path.isfile(installed):
                    os.remove(installed)

            except Exception:
                pass

        print_error(
            "Installation rolled back."
        )

    # --------------------------------------------------------
    # Post-install script
    # --------------------------------------------------------

    if has_exec_script:

        print(
            "-> Running post-install script "
            "(mpkgexec)..."
        )

        try:

            os.chmod(
                exec_script_src,
                0o755
            )

            subprocess.run(
                [
                    "xattr",
                    "-d",
                    "com.apple.quarantine",
                    exec_script_src
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            subprocess.run(
                [exec_script_src],
                check=True
            )

            print(
                "-> Post-install script "
                "finished successfully."
            )

        except subprocess.CalledProcessError:

            print(
                f"{YELLOW}WARNING: "
                "Post-install script exited "
                f"with an error.{RESET}"
            )

    # --------------------------------------------------------
    # Registry
    # --------------------------------------------------------

    db = load_db()

    db[repo] = {
        "files": installed_files,
        "noclean": bool(noclean)
    }

    save_db(db)

    print_success(
        f"Successfully installed {repo} "
        f"(noclean={noclean})"
    )

    if is_update:

        print_success(
            f"Package {repo} was updated successfully."
        )


# ============================================================
# List
# ============================================================

def list_packages():

    print_header(
        "Installed Packages"
    )

    db = load_db()

    if not db:

        print(
            "No packages installed."
        )

        return

    for repo, info in db.items():

        flag = (
            " [NO-CLEAN]"
            if info.get("noclean")
            else ""
        )

        print(
            f"* {GREEN}{repo}{RESET}"
            f"{flag} "
            f"({len(info.get('files', []))} files)"
        )


# ============================================================
# Clean
# ============================================================

def get_manager_path():
    """
    Resolve the actual mpkg executable/script path.

    The path must be an absolute path and must not be a
    protected system path.
    """

    manager_path = normalize_path(
        sys.argv[0]
    )

    if not os.path.isabs(manager_path):
        return None

    # Never allow clean to delete a system binary.

    if path_in_list(
        manager_path,
        BLACKLIST
    ):
        return None

    return manager_path

def clean_cache():

    print_header(
        "Cleaning mpkg Cache"
    )

    if not os.path.exists(CACHE_DIR):

        print(
            "Cache does not exist."
        )

        return

    try:

        shutil.rmtree(
            CACHE_DIR
        )

        os.makedirs(
            CACHE_DIR,
            exist_ok=True
        )

        print_success(
            "mpkg cache has been completely cleared."
        )

    except Exception as e:

        print_error(
            f"Could not remove cache: {e}"
        )

def clean_all():

    print_header(
        "Deep Cleaning mpkg System"
    )

    db = load_db()

    # --------------------------------------------------------
    # Determine manager path
    # --------------------------------------------------------

    manager_path = get_manager_path()

    if not manager_path:

        print_error(
            "Could not safely determine the mpkg "
            "manager path. Clean aborted."
        )

    # --------------------------------------------------------
    # Build package list
    # --------------------------------------------------------

    to_delete = []

    protected_packages = []

    for repo, info in db.items():

        if info.get("noclean"):

            protected_packages.append(repo)

        else:

            to_delete.append(repo)

    # --------------------------------------------------------
    # Show destructive operation
    # --------------------------------------------------------

    print(
        f"\n{RED}{BOLD}"
        "WARNING: THIS WILL COMPLETELY REMOVE MPKG"
        f"{RESET}"
    )

    print()

    print(
        f"{YELLOW}The following packages will be removed:{RESET}"
    )

    if to_delete:

        for repo in to_delete:

            print(
                f"  {RED}- {repo}{RESET}"
            )

    else:

        print(
            "  None"
        )

    print()

    print(
        f"{GREEN}The following packages have --noclean "
        f"and will NOT be removed:{RESET}"
    )

    if protected_packages:

        for repo in protected_packages:

            print(
                f"  {GREEN}- {repo}{RESET}"
            )

    else:

        print(
            "  None"
        )

    print()

    print(
        f"{YELLOW}The mpkg manager itself will also be removed:{RESET}"
    )

    print(
        f"  {manager_path}"
    )

    print()

    print(
        f"{RED}{BOLD}"
        "This operation cannot be undone."
        f"{RESET}"
    )

    # --------------------------------------------------------
    # Security confirmation
    # --------------------------------------------------------

    confirmation = input(
        "\nType 'CLEAN' to continue: "
    ).strip()

    if confirmation != "CLEAN":

        print(
            f"{YELLOW}Clean cancelled.{RESET}"
        )

        return

    print()

    # --------------------------------------------------------
    # Remove normal packages
    # --------------------------------------------------------

    for repo in to_delete:

        print(
            f"{BLUE}-> Removing {repo}...{RESET}"
        )

        uninstall_package(
            repo,
            silent=True
        )

        print(
            f"{GREEN}-> Removed {repo}{RESET}"
        )

    # --------------------------------------------------------
    # Reload database after package removal
    # --------------------------------------------------------

    try:
        db = load_db()
    except SystemExit:
        db = {}

    # --------------------------------------------------------
    # Remove cache
    # --------------------------------------------------------

    if os.path.exists(CACHE_DIR):

        try:

            shutil.rmtree(
                CACHE_DIR
            )

            print(
                f"{GREEN}-> Cache removed.{RESET}"
            )

        except Exception as e:

            print(
                f"{YELLOW}WARNING: Could not remove "
                f"cache: {e}{RESET}"
            )

    # --------------------------------------------------------
    # Remove registry
    # --------------------------------------------------------

    if os.path.exists(DB_PATH):

        try:

            os.remove(
                DB_PATH
            )

            print(
                f"{GREEN}-> Registry removed.{RESET}"
            )

        except Exception as e:

            print(
                f"{YELLOW}WARNING: Could not remove "
                f"registry: {e}{RESET}"
            )

    # --------------------------------------------------------
    # Remove temporary registry
    # --------------------------------------------------------

    temp_db = DB_PATH + ".tmp"

    if os.path.exists(temp_db):

        try:

            os.remove(
                temp_db
            )

        except Exception:
            pass

    # --------------------------------------------------------
    # Remove mpkg data directory if empty
    # --------------------------------------------------------

    if os.path.isdir(MPKG_DIR):

        try:

            if not os.listdir(MPKG_DIR):

                os.rmdir(
                    MPKG_DIR
                )

                print(
                    f"{GREEN}-> mpkg data directory removed."
                    f"{RESET}"
                )

        except OSError:
            pass

    # --------------------------------------------------------
    # Self-uninstall
    # --------------------------------------------------------

    print()

    print(
        f"{BLUE}-> Removing mpkg manager:"
        f"{RESET} {manager_path}"
    )

    # Final safety check before self deletion.

    manager_path = normalize_path(
        manager_path
    )

    if path_in_list(
        manager_path,
        BLACKLIST
    ):

        print_error(
            "Final safety check failed. "
            "Manager was NOT removed."
        )

    try:

        if not os.path.isfile(manager_path):

            print_error(
                "Manager executable was not found. "
                "Self-uninstall aborted."
            )

        os.remove(
            manager_path
        )

    except Exception as e:

        print_error(
            f"Could not remove mpkg manager: {e}"
        )

    print()

    print_success(
        "mpkg has been completely removed."
    )

    if protected_packages:

        print(
            f"\n{GREEN}"
            "Packages protected by --noclean were left installed."
            f"{RESET}"
        )

    print(
        "\nGoodbye."
    )

# ============================================================
# Update All
# ============================================================

def update_all():

    print_header(
        "Updating All Packages"
    )

    db = load_db()

    if not db:

        print(
            "No packages installed."
        )

        return

    # --------------------------------------------------------
    # Create a snapshot of installed packages.
    # This is important because install_package() modifies
    # the registry during the update.
    # --------------------------------------------------------

    packages = []

    for repo, info in db.items():

        packages.append({
            "repo": repo,
            "noclean": bool(
                info.get("noclean", False)
            )
        })

    print(
        f"\nFound {len(packages)} installed "
        f"package(s).\n"
    )

    for package in packages:

        repo = package["repo"]
        noclean = package["noclean"]

        print(
            f"{BLUE}"
            f"-> Updating {repo}"
            f"{' [NO-CLEAN]' if noclean else ''}"
            f"{RESET}"
        )

        try:

            install_package(
                repo,
                noclean=noclean
            )

        except SystemExit as e:

            # install_package() uses print_error(), which
            # normally terminates the entire process.
            # Keep the behavior consistent with the rest
            # of mpkg.
            raise e

        print(
            f"{GREEN}"
            f"-> Finished updating {repo}"
            f"{RESET}\n"
        )

    print_success(
        "All installed packages have been updated."
    )

# ============================================================
# CLI
# ============================================================

def print_usage():

    print(
        "Usage:"
    )

    print(
        "  mpkg -i <user/repo> [--noclean]"
    )

    print(
        "  mpkg -u <user/repo>"
    )

    print(
        "  mpkg -ua"
    )

    print(
        "  mpkg -l"
    )

    print(
        "  mpkg -cc"
    )

    print(
        "  mpkg -clean"
    )
    print(
        "  mpkg -irb"
    )
    print(
        "  mpkg -rrb"
    )


def install_root_biometric():
    """
    Enable Touch ID for sudo on macOS (14 Sonoma and newer)
    using /etc/pam.d/sudo_local.
    """
    print_header("Installing Root Biometric (Touch ID for sudo)")

    template_path = "/etc/pam.d/sudo_local.template"
    target_path = "/etc/pam.d/sudo_local"

    if not os.path.exists(template_path):
        print_error(
            "Template '/etc/pam.d/sudo_local.template' not found. "
            "This feature requires macOS 14 Sonoma or newer."
        )

    try:
        with open(template_path, "r") as f:
            content = f.read()

        updated_content = content.replace(
            "#auth       sufficient     pam_tid.so",
            "auth       sufficient     pam_tid.so"
        )

        if updated_content == content:
            updated_content = content.replace("#auth", "auth", 1)

        with open(target_path, "w") as f:
            f.write(updated_content)

        os.chmod(target_path, 0o444)
        print_success("Touch ID for sudo has been enabled (/etc/pam.d/sudo_local).")

    except Exception as e:
        print_error(f"Failed to configure Touch ID for sudo: {e}")


def remove_root_biometric():
    """
    Disable Touch ID for sudo on macOS by removing /etc/pam.d/sudo_local.
    """
    print_header("Removing Root Biometric (Touch ID for sudo)")

    target_path = "/etc/pam.d/sudo_local"

    if not os.path.exists(target_path):
        print(f"{YELLOW}Touch ID for sudo is already disabled ({target_path} does not exist).{RESET}")
        return

    try:
        os.remove(target_path)
        print_success("Touch ID for sudo has been disabled (/etc/pam.d/sudo_local removed).")
    except Exception as e:
        print_error(f"Failed to remove Touch ID for sudo: {e}")


def elevate_if_needed():
    """
    Re-execute mpkg with sudo if not currently running as root.
    Handles both PyInstaller frozen binaries and regular Python scripts.
    """
    if os.geteuid() != 0:
        print(f"{YELLOW}-> Root privileges required. Elevating with sudo...{RESET}")
        try:
            if getattr(sys, "frozen", False):
                exe_path = shutil.which(sys.argv[0]) or os.path.abspath(sys.argv[0])
                os.execvp("sudo", ["sudo", exe_path] + sys.argv[1:])
            else:
                os.execvp("sudo", ["sudo", sys.executable] + sys.argv)
        except Exception as e:
            print_error(f"Failed to elevate privileges with sudo: {e}")


def main():

    # --------------------------------------------------------
    # Arguments
    # --------------------------------------------------------

    if len(sys.argv) < 2:

        print_usage()
        sys.exit(1)

    action = sys.argv[1]

    # --------------------------------------------------------
    # Read-only commands (no sudo required)
    # --------------------------------------------------------

    if action == "-l":
        if not os.path.exists(DB_PATH):
            print_header("Installed Packages")
            print("No packages installed.")
            return
        list_packages()
        return

    # --------------------------------------------------------
    # Root check & auto-elevation
    # --------------------------------------------------------

    elevate_if_needed()

    init_system()

    # --------------------------------------------------------
    # Install
    # --------------------------------------------------------

    if action == "-i":

        if len(sys.argv) < 3:

            print_error(
                "Please specify a GitHub repository "
                "(e.g. 'user/repo')."
            )

        repo = sys.argv[2]

        noclean = (
            "--noclean" in sys.argv[3:]
        )

        install_package(
            repo,
            noclean
        )

    # --------------------------------------------------------
    # Uninstall
    # --------------------------------------------------------

    elif action == "-u":

        if len(sys.argv) < 3:

            print_error(
                "Please specify a GitHub repository "
                "to uninstall."
            )

        repo = sys.argv[2]

        uninstall_package(
            repo
        )

    # --------------------------------------------------------
    # Update All
    # --------------------------------------------------------

    elif action == "-ua":

        update_all()

    # --------------------------------------------------------
    # Clean Cache
    # --------------------------------------------------------

    elif action == "-cc":

        clean_cache()

    # --------------------------------------------------------
    # Clean
    # --------------------------------------------------------

    elif action == "-clean":

        clean_all()

    # --------------------------------------------------------
    # Install Root Biometric
    # --------------------------------------------------------

    elif action in ("-irb", "--install-root-biometric"):
        install_root_biometric()

    # --------------------------------------------------------
    # Remove Root Biometric
    # --------------------------------------------------------

    elif action in ("-rrb", "--remove-root-biometric"):
        remove_root_biometric()

    # --------------------------------------------------------
    # Unknown
    # --------------------------------------------------------

    else:

        print_error(
            f"Unknown command '{action}'"
        )


if __name__ == "__main__":
    main()
