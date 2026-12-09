# Shared source checkout functions for the Android and Linux CI builds.
# The caller supplies the absolute repository path in ROOT_DIR.

native_dep_revision() {
  git -C "${ROOT_DIR}" rev-parse --verify ":third_party/upstream/$1"
}

checkout_native_dep() {
  local name="$1" revision="$2" dir="$3" url
  url="$(git config --file "${ROOT_DIR}/.gitmodules" --get "submodule.${name}.url")" || return 1

  if [[ ! -d "$dir/.git" ]]; then
    git init --quiet "$dir" || return 1
  fi
  git -C "$dir" config remote.origin.url "$url" || return 1
  if ! git -C "$dir" cat-file -e "${revision}^{commit}" 2>/dev/null; then
    git -C "$dir" fetch --depth 1 origin "$revision" || return 1
  fi
  git -C "$dir" checkout --detach --force "$revision" || return 1
  git -C "$dir" submodule update --init --recursive
}
