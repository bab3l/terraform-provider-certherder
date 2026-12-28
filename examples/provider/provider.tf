terraform {
  required_version = ">= 1.11"
  required_providers {
    certherder = {
      source  = "bab3l/certherder"
      version = "~> 0.1"
    }
  }
}

# The API key comes from the environment variable CERTHERDER_API_KEY.
provider "certherder" {
  url = "https://certs.example.com"
}
