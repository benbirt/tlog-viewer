# insights.json is written from insights.ts by //posthog:insights. rules_tofu
# supplies the module below from @posthog, so tofu init fetches nothing from
# git.

module "usage" {
  source = "git::https://github.com/benbirt/posthog.git//dashboard"

  name        = "tlog-viewer usage"
  description = "How tlog.benbirt.io is used. Managed in github.com/benbirt/tlog-viewer (posthog/): change it there, not here."
  insights    = jsondecode(file("${path.module}/insights.json"))
}
