# Shared by app/scripts/build-engine.sh, exit-server/scripts/build.sh and check.sh; sourced, not run. Names no deployment.

# pick LIST BUILD: patch names in LIST marked BUILD.
pick() { awk -v b="$2" '/^#/ || !NF {next} {for (i=2; i<=NF; i++) if ($i==b) {print $1; next}}' "$1" ; }

# copy_new_files SRC DST: copies the files under SRC into DST, refusing to overwrite one that already exists.
copy_new_files() {
  local f
  while read -r f; do
    [ ! -e "$2/$f" ] || { echo "new file already exists in the worktree: $f (from $1)" >&2; return 1; }
  done < <(cd "$1" && find . -type f | sed 's|^\./||')
  cp -r "$1/." "$2/"
}

# apply_patches PDIR LIST BUILD WORKTREE: the patches LIST marks BUILD, in order, onto a NetBird worktree.
# Each is applied, then the new files in PDIR/<patch name>/ (when that folder exists) are copied over the worktree.
# Every patch file is checked first, so a missing one stops the build before the tree is touched.
apply_patches() {
  local pdir=$1 list=$2 build=$3 wt=$4 p n=0
  while read -r p; do
    [ -f "$pdir/$p" ] || { echo "patch not found: $pdir/$p" >&2; return 1; }
    n=$((n + 1))
  done < <(pick "$list" "$build")
  [ "$n" -gt 0 ] || { echo "no $build patches in $list" >&2; return 1; }
  while read -r p; do
    git -C "$wt" apply "$pdir/$p" || { echo "$p does not apply ($build)" >&2; return 1; }
    if [ -d "$pdir/${p%.patch}" ]; then copy_new_files "$pdir/${p%.patch}" "$wt" || return 1; fi
  done < <(pick "$list" "$build")
}

# ensure_rev DIR URL REV [CLONE_ARGS...]: DIR holds REV (refs/tags/<tag>, or a commit): cloned from URL with CLONE_ARGS
# when missing, fetched when REV is absent. Fails with a message when REV is still absent; the caller decides what that means.
ensure_rev() {
  local dir=$1 url=$2 rev=$3
  shift 3
  if [ ! -d "$dir" ]; then
    git clone -q "$@" "$url" "$dir" >/dev/null 2>&1 || { echo "cannot clone $url into $dir" >&2; return 1; }
  fi
  git -C "$dir" rev-parse -q --verify "$rev^{commit}" >/dev/null && return 0
  case $rev in
    refs/tags/*) git -C "$dir" fetch -q origin tag "${rev#refs/tags/}" >/dev/null 2>&1 || true ;;
    *) git -C "$dir" fetch -q origin >/dev/null 2>&1 || true ;;
  esac
  git -C "$dir" rev-parse -q --verify "$rev^{commit}" >/dev/null || { echo "$dir has no $rev" >&2; return 1; }
}

# worktree_add SRC DIR REV: a fresh detached worktree, replacing any left over.
worktree_add() {
  worktree_drop "$1" "$2"
  git -C "$1" worktree add -q --detach "$2" "$3"
}

# worktree_drop SRC DIR
worktree_drop() {
  git -C "$1" worktree remove --force "$2" 2>/dev/null || true
  rm -rf "$2"
  git -C "$1" worktree prune
}
