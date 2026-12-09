#!/bin/sh
# Download the public advisory data that `oidome scan --repo` reads.
#
# It fetches one zip per ecosystem from OSV.dev's public bucket. The request
# names the ecosystem and says nothing about you or your packages.
#
#   sh refresh-advisories.sh [ECOSYSTEM...]    # npm, PyPI or both (the default)
#
# Settings, as environment variables:
#   OIDOME_ADVISORIES     where the data is kept (default ~/.cache/oidome/advisories)
#   OIDOME_REFRESH_HOURS  leave a file alone if it is newer than this (default 24)
set -eu

folder="${OIDOME_ADVISORIES:-$HOME/.cache/oidome/advisories}"
hours="${OIDOME_REFRESH_HOURS:-24}"
source="https://osv-vulnerabilities.storage.googleapis.com"

case "$hours" in
  '' | *[!0-9]*)
    echo "OIDOME_REFRESH_HOURS must be a whole number." >&2
    exit 2
    ;;
esac
[ "$#" -gt 0 ] || set -- npm PyPI
for ecosystem in "$@"; do
  case "$ecosystem" in
    npm | PyPI) ;;
    *)
      echo "Unknown ecosystem. Use npm or PyPI." >&2
      exit 2
      ;;
  esac
done

mkdir -p "$folder"
for ecosystem in "$@"; do
  file="$folder/$ecosystem.zip"
  # Zero hours means always download. find treats "-mmin -0" differently by system.
  if [ "$hours" -gt 0 ] && [ -f "$file" ] &&
    [ -n "$(find "$file" -mmin "-$((hours * 60))")" ]; then
    echo "$ecosystem: refreshed in the last $hours hours, left alone"
    continue
  fi
  echo "$ecosystem: downloading"
  # Download beside the old copy, so a failed download leaves the old one in place.
  if ! curl --fail --silent --show-error --location --retry 3 \
    --output "$file.part" "$source/$ecosystem/all.zip"; then
    rm -f "$file.part"
    echo "$ecosystem: download failed, the old copy (if any) is unchanged" >&2
    exit 1
  fi
  mv "$file.part" "$file"
done
echo "Advisory data is in $folder"
