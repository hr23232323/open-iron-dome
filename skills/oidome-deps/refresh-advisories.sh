#!/bin/sh
# Download the public advisory data that `oidome scan --repo` reads.
#
# Fetch OSV ecosystem archives and the public CISA KEV catalog. Neither
# request identifies the repository or its packages.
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
refresh() {
  file="$folder/$1"
  url="$2"
  # Zero hours means always download. find treats "-mmin -0" differently by system.
  if [ "$hours" -gt 0 ] && [ -f "$file" ] &&
    [ -n "$(find "$file" -mmin "-$((hours * 60))")" ]; then
    echo "$1: refreshed in the last $hours hours, left alone"
    return 0
  fi
  echo "$1: downloading"
  # Download beside the old copy, so a failed download leaves the old one in place.
  if ! curl --fail --silent --show-error --location --retry 3 \
    --output "$file.part" "$url"; then
    rm -f "$file.part"
    echo "$1: download failed, the old copy (if any) is unchanged" >&2
    exit 1
  fi
  mv "$file.part" "$file"
}
for ecosystem in "$@"; do
  refresh "$ecosystem.zip" "$source/$ecosystem/all.zip"
done
refresh cisa-kev.json "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
echo "Advisory data is in $folder"
