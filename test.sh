#!/bin/sh
# Every check that needs no network and no ZanAuth.
set -eu
cd "$(dirname "$0")"
ruby -w test/offline.rb
