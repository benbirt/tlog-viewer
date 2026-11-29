#!/usr/bin/env bash
# Plans, applies or checks queries for the PostHog dashboard locally, with
# keys from KDE Wallet. CI applies on pushes to main; this is for trying a
# change first.
#   posthog/run.sh plan|apply|check-queries
set -o errexit -o nounset -o pipefail

secret() { nix shell nixpkgs#libsecret --command secret-tool lookup "$@"; }

POSTHOG_API_KEY=$(secret service posthog project 306168)
CLOUDFLARE_API_TOKEN=$(secret service cloudflare token tlog-viewer-tofu)
export POSTHOG_API_KEY CLOUDFLARE_API_TOKEN

case "${1:-}" in
  plan | apply)
    # The state bucket's S3 keys: the token's ID and its SHA-256.
    AWS_ACCESS_KEY_ID=8fb4888645df6514203e014c5739184a
    AWS_SECRET_ACCESS_KEY=$(printf '%s' "$CLOUDFLARE_API_TOKEN" | sha256sum | cut -d ' ' -f 1)
    export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
    exec bazel run "//posthog:posthog.$1"
    ;;
  check-queries) exec bazel run //posthog:insights.check ;;
  *)
    echo "usage: $0 plan|apply|check-queries" >&2
    exit 2
    ;;
esac
