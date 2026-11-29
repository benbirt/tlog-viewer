# PostHog dashboard for tlog.benbirt.io (see README.md, "Usage analytics").
# Changes made in PostHog's UI are put back by the next apply. CI plans on
# pull requests and applies on pushes to main (.github/workflows/posthog.yaml).
#
# Credentials come from the environment:
#   POSTHOG_API_KEY       personal API key limited to project 306168
#   AWS_ACCESS_KEY_ID     ID of CLOUDFLARE_API_TOKEN (state bucket)
#   AWS_SECRET_ACCESS_KEY SHA-256 of CLOUDFLARE_API_TOKEN
# Locally, with keys in KDE Wallet: posthog/run.sh plan

terraform {
  required_providers {
    posthog = {
      source  = "PostHog/posthog"
      version = "1.0.32"
    }
  }

  # State lives in Cloudflare R2, in benbirt.io's bucket under its own key.
  # R2 supports the conditional writes use_lockfile needs; the skip_* flags
  # turn off AWS-only checks.
  backend "s3" {
    bucket                      = "benbirt-io-tofu-state"
    key                         = "tlog-viewer/posthog/terraform.tfstate"
    region                      = "auto"
    endpoints                   = { s3 = "https://5154cc96c06ec81c712d8fd51a642c9c.eu.r2.cloudflarestorage.com" }
    use_lockfile                = true
    use_path_style              = true
    skip_credentials_validation = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
    skip_metadata_api_check     = true
    skip_s3_checksum            = true
  }
}

# The project is shared with the owner's other sites; every insight counts
# only this site's events.
provider "posthog" {
  host       = "https://eu.posthog.com"
  project_id = "306168"
}
