data "certherder_consumer" "web" {
  name = "web"
}

data "certherder_certificate" "www" {
  name        = "www"
  consumer_id = data.certherder_consumer.web.id
}
