#!/usr/bin/env bash
# Install xbox, xbox-mailbox, and rubyask into a user bin directory (default ~/.local/bin)
# along with fish shell completions (default ~/.config/fish/completions).
# Does NOT modify global shell rc files or agterm-agent-tools settings.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN_DIR="${XBOX_RUBYBOX_BIN_DIR:-$HOME/.local/bin}"
FISH_DIR="${XBOX_RUBYBOX_FISH_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions}"
DRY_RUN=false

usage() {
    cat <<'EOF'
Usage: scripts/install-cli.sh [--bin-dir DIR] [--fish-dir DIR] [--dry-run]

Builds and installs:
  - xbox
  - xbox-mailbox
  - rubyask
and copies fish completions:
  - xbox.fish
  - xbox-mailbox.fish

Does not alter fish config, agterm hooks, or global settings.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --bin-dir)
            BIN_DIR="$2"
            shift 2
            ;;
        --fish-dir)
            FISH_DIR="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$DRY_RUN" = true ]; then
    printf '[dry-run] Would build xbox, xbox-mailbox, rubyask from %s\n' "$REPO_DIR"
    printf '[dry-run] Would install binaries into %s\n' "$BIN_DIR"
    printf '[dry-run] Would install fish completions into %s\n' "$FISH_DIR"
    exit 0
fi

mkdir -p "$BIN_DIR" "$FISH_DIR"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

(
    cd "$REPO_DIR"
    go build -o "$tmp_dir/xbox" ./cmd/xbox
    go build -o "$tmp_dir/xbox-mailbox" ./cmd/xbox-mailbox
    go build -o "$tmp_dir/rubyask" ./ask
)

install -m 0755 "$tmp_dir/xbox" "$BIN_DIR/xbox"
install -m 0755 "$tmp_dir/xbox-mailbox" "$BIN_DIR/xbox-mailbox"
install -m 0755 "$tmp_dir/rubyask" "$BIN_DIR/rubyask"

install -m 0644 "$REPO_DIR/shell/fish/completions/xbox.fish" "$FISH_DIR/xbox.fish"
install -m 0644 "$REPO_DIR/shell/fish/completions/xbox-mailbox.fish" "$FISH_DIR/xbox-mailbox.fish"

printf 'Installed xbox, xbox-mailbox, rubyask -> %s\n' "$BIN_DIR"
printf 'Installed fish completions -> %s\n' "$FISH_DIR"
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *)
        printf 'Note: add %s to PATH in fish with:\n  fish_add_path %s\n' "$BIN_DIR" "$BIN_DIR"
        ;;
esac
