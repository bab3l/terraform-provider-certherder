data "certherder_version" "server" {}

output "server_version" {
  value = data.certherder_version.server.version
}
